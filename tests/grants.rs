//! A04 behavior: durable grants, route requests and owner approvals. Synthetic owner
//! keys and passkeys, deterministic entropy, a fake clock and temporary databases.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use carrothole::Consent;
use carrothole::identity::{
    EnrollmentId, Entropy, EntropyUnavailable, PublicKey, VerifiedEnrollmentRequest,
    enrollment_request_message,
};
use carrothole::identity::{HostIdentity, OfflineOwnerProof, OwnerKeyCommitment, SEED_LEN};
use carrothole::owner::{
    Assertion, Attestation, CreationOptions, ObjectDigest, OwnerAction, OwnerAuthority,
    RelyingParty, VerifiedOwnerCommand, WriteSession,
};
use carrothole::policy::{
    AUDIT_RETENTION, Authorization, CONFIRMATION_WINDOW, DECISION_VERSION, Destination, GrantScope,
    GrantSpec, GrantStatus, Hostname, MAX_CLOCK_JUMP, MAX_DEVICE_AUDIT, MAX_GRANTS,
    MAX_PENDING_CLEANUP, MAX_RETAINED_REQUESTS, MAX_ROUTE_LIFETIME, OperationId, PolicyError,
    PortRange, PublicBinding, PublicRequest, RequestId, RequestStatus, Reserved, RouteRequestView,
    RouteSpec, ServerName, TrustRoot, TrustedHttpSpec, WorkKind, access_extension_digest,
    approval_digest, check_authorization, check_enrollment_active, trusted_http_approval_digest,
};
use carrothole::routes::{LEASE_SECONDS, QUARANTINE_SECONDS, ReservationState};
use carrothole::store::{EnrollmentView, HostState, Store, open_host_state};
use sha2::{Digest, Sha256};

const NOW: u64 = 1_800_000_000;
const DAY: u64 = 24 * 60 * 60;
const BUSY: Duration = Duration::from_millis(100);
const RP_ID: &str = "carrothole.example.com";
const ORIGIN: &str = "https://carrothole.example.com";

// ---- Fixtures ----

/// Deterministic entropy: every fill starts with a big-endian counter.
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

struct Constant(u8);

impl Entropy for Constant {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyUnavailable> {
        buf.fill(self.0);
        Ok(())
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "carrothole-a04-{}-{}-{name}",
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

fn owner_key() -> HostIdentity {
    HostIdentity::from_seed(&zeroize::Zeroizing::new([9; SEED_LEN])).unwrap()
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

fn public(key: &HostIdentity) -> PublicKey {
    key.public_key()
}

fn name(text: &str) -> Hostname {
    Hostname::parse(text).unwrap()
}

fn port(p: u16) -> NonZeroU16 {
    NonZeroU16::new(p).unwrap()
}

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// The management name, the zone apex and infrastructure ports.
fn reserved() -> Reserved {
    Reserved::new(
        name("example.com"),
        name("carrothole.example.com"),
        vec![port(443), port(8443)],
        vec![port(443)],
    )
}

fn op(n: u8) -> OperationId {
    OperationId::from_bytes([n; 16])
}

struct Device {
    public: PublicKey,
    enrollment: EnrollmentId,
    view: EnrollmentView,
}

struct Host {
    _dir: TempDir,
    state_dir: PathBuf,
    state: Option<HostState>,
    owner: OwnerAuthority,
    ids: Seeded,
}

impl Host {
    fn new(name: &str) -> Self {
        let dir = TempDir::new(name);
        let state_dir = dir.0.join("state");
        let mut state = open_host_state(&state_dir, &mut Constant(7), BUSY).unwrap();
        let rp = RelyingParty::for_management_host(RP_ID).unwrap();
        let (owner, _) =
            OwnerAuthority::bootstrap(&mut state.store, owner_commitment(), rp, NOW).unwrap();
        Self {
            _dir: dir,
            state_dir,
            state: Some(state),
            owner,
            ids: Seeded(1),
        }
    }

    fn store(&mut self) -> &mut Store {
        &mut self.state.as_mut().unwrap().store
    }

    fn host_key(&self) -> PublicKey {
        self.state.as_ref().unwrap().identity.public_key()
    }

    /// Close the store (process exit) and start again from the same state directory.
    fn restart(&mut self) {
        self.state = None;
        self.state = Some(open_host_state(&self.state_dir, &mut Constant(7), BUSY).unwrap());
    }

    fn database(&self) -> PathBuf {
        self.state_dir.join("host.sqlite3")
    }

    /// An owner command proven with the offline owner key.
    fn command(
        &mut self,
        action: OwnerAction,
        subject: ObjectDigest,
        revision: u64,
        now: u64,
    ) -> VerifiedOwnerCommand {
        let host = self.host_key();
        let store = &mut self.state.as_mut().unwrap().store;
        let request = self
            .owner
            .begin_key_command(store, action, subject, revision, now, &mut self.ids)
            .unwrap();
        let proof = owner_proof(&request.message(&host));
        self.owner
            .finish_key_command(store, &request.ceremony, &proof, now)
            .unwrap()
    }

    /// A command used only for its owner capability (reads).
    fn reader(&mut self) -> VerifiedOwnerCommand {
        self.command(
            OwnerAction::ApproveEnrollment,
            ObjectDigest([0xaa; 32]),
            0,
            NOW,
        )
    }

    fn revision(&mut self, enrollment: &EnrollmentId) -> u64 {
        let reader = self.reader();
        self.store()
            .enrollment_revision(reader.owner(), enrollment)
            .unwrap()
    }

    fn enroll(&mut self, seed: u8, now: u64) -> Device {
        let key = HostIdentity::from_seed(&zeroize::Zeroizing::new([seed; SEED_LEN])).unwrap();
        let device = public(&key);
        let host = self.host_key();
        let message = enrollment_request_message(&host, &device, "laptop", now);
        let request = VerifiedEnrollmentRequest::verify(
            &host,
            device.as_bytes(),
            "laptop",
            now,
            &key.sign(&message),
            now,
        )
        .unwrap();
        let mut ids = Seeded(u32::from(seed) << 16);
        let view = self
            .store()
            .request_enrollment(&request, now, &mut ids)
            .unwrap();
        Device {
            public: device,
            enrollment: view.id,
            view,
        }
    }

    fn approve(&mut self, device: &Device) {
        let command = self.command(
            OwnerAction::ApproveEnrollment,
            ObjectDigest::enrollment(&device.view),
            0,
            NOW,
        );
        assert_eq!(
            self.store()
                .approve_device(command, &device.enrollment, NOW),
            Ok(1)
        );
    }

    fn active_device(&mut self, seed: u8) -> Device {
        let device = self.enroll(seed, NOW);
        self.approve(&device);
        device
    }

    fn grant(&mut self, device: &Device, spec: &GrantSpec) -> Result<GrantViewLite, PolicyError> {
        let revision = self.revision(&device.enrollment);
        let command = self.command(
            OwnerAction::ChangeGrant,
            spec.creation_digest(&device.enrollment),
            revision,
            NOW,
        );
        let store = &mut self.state.as_mut().unwrap().store;
        let result = store.create_grant(
            command,
            &device.enrollment,
            spec,
            &reserved(),
            NOW,
            &mut self.ids,
        );
        result.map(|g| GrantViewLite {
            id: g.id,
            digest: g.digest,
        })
    }

    fn revoke_grant(&mut self, device: &Device, grant: &GrantViewLite, now: u64) {
        let revision = self.revision(&device.enrollment);
        let command = self.command(OwnerAction::ChangeGrant, grant.digest, revision, now);
        let view = self.store().revoke_grant(command, &grant.id, now).unwrap();
        assert_eq!(view.status, GrantStatus::Revoked);
    }

    fn revoke(&mut self, device: &Device, now: u64) {
        let revision = self.revision(&device.enrollment);
        let command = self.command(
            OwnerAction::RevokeEnrollment,
            ObjectDigest::enrollment(&device.view),
            revision,
            now,
        );
        self.store()
            .revoke_device(command, &device.enrollment, now)
            .unwrap();
    }

    fn request(
        &mut self,
        device: &Device,
        operation: u8,
        spec: RouteSpec,
        now: u64,
    ) -> Result<RouteRequestView, PolicyError> {
        let store = &mut self.state.as_mut().unwrap().store;
        store.request_route(
            &device.public,
            &device.enrollment,
            &op(operation),
            spec,
            &reserved(),
            now,
            &mut self.ids,
        )
    }

    fn confirm(
        &mut self,
        device: &Device,
        request: &RouteRequestView,
        now: u64,
    ) -> Result<Authorization, PolicyError> {
        let revision = self.revision(&device.enrollment);
        let command = self.command(OwnerAction::ConfirmRequest, request.digest, revision, now);
        self.store().confirm_route(command, &request.id, now)
    }

    fn authorization(
        &mut self,
        request: &RequestId,
        now: u64,
    ) -> Result<Authorization, PolicyError> {
        self.store().authorization(request, now)
    }
}

struct GrantViewLite {
    id: carrothole::policy::GrantId,
    digest: ObjectDigest,
}

fn spec(scope: GrantScope, consent: Consent) -> GrantSpec {
    GrantSpec {
        scope,
        consent,
        private_network: false,
        persistent: false,
        max_lifetime: 3600,
        quota: 4,
        expires_at: NOW + DAY,
    }
}

fn http_grant(host: &str, consent: Consent) -> GrantSpec {
    spec(GrantScope::Http(name(host)), consent)
}

fn tcp_grant(low: u16, high: u16, consent: Consent) -> GrantSpec {
    spec(GrantScope::Tcp(PortRange::new(low, high).unwrap()), consent)
}

fn udp_grant(low: u16, high: u16, consent: Consent) -> GrantSpec {
    spec(GrantScope::Udp(PortRange::new(low, high).unwrap()), consent)
}

fn http_route(host: Option<&str>, local: u16) -> RouteSpec {
    RouteSpec {
        public: PublicRequest::Http(host.map(name)),
        destination: Destination::local_http(port(local)),
        private_network: false,
        persistent: false,
        lifetime: 600,
    }
}

fn tcp_route(public: Option<u16>, local: u16) -> RouteSpec {
    RouteSpec {
        public: PublicRequest::Tcp(public.map(port)),
        destination: Destination::Tcp(addr(&format!("127.0.0.1:{local}"))),
        private_network: false,
        persistent: false,
        lifetime: 600,
    }
}

fn udp_route(public: Option<u16>, local: u16) -> RouteSpec {
    RouteSpec {
        public: PublicRequest::Udp(public.map(port)),
        destination: Destination::Udp(addr(&format!("127.0.0.1:{local}"))),
        private_network: false,
        persistent: false,
        lifetime: 600,
    }
}

fn raw(path: &Path) -> rusqlite::Connection {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA recursive_triggers = ON;")
        .unwrap();
    conn
}

fn rejected(result: rusqlite::Result<usize>, reason: &str) {
    let error = result.unwrap_err().to_string();
    assert!(error.contains(reason), "{error} does not contain {reason}");
}

// ---- Synthetic passkey (ES256), enough for one signed-in command ----

struct Passkey {
    id: Vec<u8>,
    key: p256::ecdsa::SigningKey,
    counter: u32,
}

impl Passkey {
    fn new(seed: u8) -> Self {
        Self {
            id: vec![seed; 32],
            key: p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap(),
            counter: 0,
        }
    }

    fn client_data(kind: &str, challenge: &[u8; 32]) -> Vec<u8> {
        format!(
            r#"{{"type":"{kind}","challenge":"{}","origin":"{ORIGIN}","crossOrigin":false}}"#,
            b64url(challenge)
        )
        .into_bytes()
    }

    fn register(&self, options: &CreationOptions) -> Attestation {
        let point = self.key.verifying_key().to_sec1_point(false);
        let bytes = point.as_bytes();
        let cose = cbor_map(&[
            (cbor_int(1), cbor_int(2)),
            (cbor_int(3), cbor_int(-7)),
            (cbor_int(-1), cbor_int(1)),
            (cbor_int(-2), cbor_bytes(&bytes[1..33])),
            (cbor_int(-3), cbor_bytes(&bytes[33..65])),
        ]);
        let mut auth_data = Sha256::digest(RP_ID).to_vec();
        auth_data.push(0x01 | 0x04 | 0x40);
        auth_data.extend_from_slice(&self.counter.to_be_bytes());
        auth_data.extend_from_slice(&[0; 16]);
        auth_data.extend_from_slice(&(self.id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.id);
        auth_data.extend_from_slice(&cose);
        Attestation {
            credential_id: self.id.clone(),
            client_data_json: Self::client_data("webauthn.create", &options.challenge),
            attestation_object: cbor_map(&[
                (cbor_text("fmt"), cbor_text("none")),
                (cbor_text("attStmt"), cbor_map(&[])),
                (cbor_text("authData"), cbor_bytes(&auth_data)),
            ]),
        }
    }

    fn assert(&mut self, challenge: &[u8; 32]) -> Assertion {
        self.counter += 1;
        let client_data_json = Self::client_data("webauthn.get", challenge);
        let mut auth_data = Sha256::digest(RP_ID).to_vec();
        auth_data.push(0x01 | 0x04);
        auth_data.extend_from_slice(&self.counter.to_be_bytes());
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data_json));
        let signature: p256::ecdsa::Signature =
            p256::ecdsa::signature::Signer::sign(&self.key, &signed);
        Assertion {
            credential_id: self.id.clone(),
            signature: signature.to_der().as_bytes().to_vec(),
            client_data_json,
            authenticator_data: auth_data,
            user_handle: None,
        }
    }
}

impl Host {
    /// Offline-key recovery: revokes every passkey and opens a registration.
    fn recover(&mut self, now: u64) -> CreationOptions {
        let host = self.host_key();
        let store = &mut self.state.as_mut().unwrap().store;
        let request = self
            .owner
            .begin_recovery(store, now, &mut self.ids)
            .unwrap();
        let proof = owner_proof(&request.message(&host));
        self.owner
            .finish_recovery(store, &request.ceremony, &proof, now, &mut self.ids)
            .unwrap()
    }

    /// Register `passkey` and return a write session signed in with it.
    fn passkey_session(&mut self, passkey: &mut Passkey) -> WriteSession {
        let options = self.recover(NOW);
        let attestation = passkey.register(&options);
        let ids = &mut self.ids;
        let store = &mut self.state.as_mut().unwrap().store;
        self.owner
            .finish_registration(store, None, &options.ceremony, &attestation, NOW)
            .unwrap();
        let sign_in = self.owner.begin_sign_in(store, NOW, ids).unwrap();
        let assertion = passkey.assert(&sign_in.challenge);
        let session = self
            .owner
            .finish_sign_in(store, &sign_in.ceremony, &assertion, NOW, ids)
            .unwrap();
        self.owner
            .authenticate_write(
                store,
                Some(&session.token.expose()),
                Some(&session.csrf.expose()),
                Some(ORIGIN),
                NOW,
                ids,
            )
            .unwrap()
            .session
    }

    fn passkey_command(
        &mut self,
        session: &WriteSession,
        passkey: &mut Passkey,
        action: OwnerAction,
        subject: ObjectDigest,
        revision: u64,
    ) -> VerifiedOwnerCommand {
        let store = &mut self.state.as_mut().unwrap().store;
        let options = self
            .owner
            .begin_command(
                store,
                session,
                action,
                subject,
                revision,
                NOW,
                &mut self.ids,
            )
            .unwrap();
        let assertion = passkey.assert(&options.challenge);
        self.owner
            .finish_command(store, session, &options.ceremony, &assertion, NOW)
            .unwrap()
    }
}

fn b64url(bytes: &[u8]) -> String {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let (mut bits, mut width, mut out) = (0u32, 0, String::new());
    for byte in bytes {
        bits = (bits << 8) | u32::from(*byte);
        width += 8;
        while width >= 6 {
            width -= 6;
            out.push(alphabet[((bits >> width) & 63) as usize] as char);
        }
    }
    if width > 0 {
        out.push(alphabet[((bits << (6 - width)) & 63) as usize] as char);
    }
    out
}

fn cbor_head(major: u8, n: usize) -> Vec<u8> {
    match n {
        0..=23 => vec![(major << 5) | n as u8],
        24..=255 => vec![(major << 5) | 24, n as u8],
        _ => {
            let mut v = vec![(major << 5) | 25];
            v.extend_from_slice(&(n as u16).to_be_bytes());
            v
        }
    }
}

fn cbor_int(i: i64) -> Vec<u8> {
    if i >= 0 {
        cbor_head(0, i as usize)
    } else {
        cbor_head(1, (-1 - i) as usize)
    }
}

fn cbor_bytes(b: &[u8]) -> Vec<u8> {
    let mut v = cbor_head(2, b.len());
    v.extend_from_slice(b);
    v
}

fn cbor_text(t: &str) -> Vec<u8> {
    let mut v = cbor_head(3, t.len());
    v.extend_from_slice(t.as_bytes());
    v
}

fn cbor_map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut v = cbor_head(5, entries.len());
    for (k, value) in entries {
        v.extend_from_slice(k);
        v.extend_from_slice(value);
    }
    v
}

// ---- Device approval and owner commands ----

#[test]
fn device_approval_activates_with_zero_grants_and_needs_a_matching_command() {
    let mut host = Host::new("approve");
    let device = host.enroll(1, NOW);
    let other = host.enroll(2, NOW);

    // Another enrollment's digest, or another action over the same digest, fails
    // and leaves the enrollment pending.
    let wrong_subject = host.command(
        OwnerAction::ApproveEnrollment,
        ObjectDigest::enrollment(&other.view),
        0,
        NOW,
    );
    assert_eq!(
        host.store()
            .approve_device(wrong_subject, &device.enrollment, NOW),
        Err(PolicyError::WrongSubject)
    );
    let wrong_action = host.command(
        OwnerAction::RevokeEnrollment,
        ObjectDigest::enrollment(&device.view),
        0,
        NOW,
    );
    assert_eq!(
        host.store()
            .approve_device(wrong_action, &device.enrollment, NOW),
        Err(PolicyError::WrongAction)
    );
    assert_eq!(host.revision(&device.enrollment), 0);

    host.approve(&device);
    assert_eq!(host.revision(&device.enrollment), 1);
    let reader = host.reader();
    assert!(
        host.store()
            .grants(reader.owner(), &device.enrollment, NOW)
            .unwrap()
            .is_empty()
    );
    // Approval alone publishes nothing: every request is denied by default.
    assert_eq!(
        host.request(&device, 1, http_route(Some("app.example.com"), 3000), NOW),
        Err(PolicyError::NoGrant)
    );
    assert_eq!(
        host.request(&device, 2, tcp_route(None, 22), NOW),
        Err(PolicyError::NoGrant)
    );

    // A pending enrollment can be approved only before its deadline, and a pending
    // device can request nothing.
    let late = host.enroll(3, NOW);
    assert_eq!(
        host.request(&late, 1, http_route(None, 3000), NOW),
        Err(PolicyError::NotActive)
    );
    let deadline = NOW + 15 * 60;
    let command = host.command(
        OwnerAction::ApproveEnrollment,
        ObjectDigest::enrollment(&late.view),
        0,
        NOW,
    );
    assert_eq!(
        host.store()
            .approve_device(command, &late.enrollment, deadline),
        Err(PolicyError::Expired)
    );
    let unknown = host.command(
        OwnerAction::ApproveEnrollment,
        ObjectDigest::enrollment(&late.view),
        0,
        NOW,
    );
    assert_eq!(
        host.store().approve_device(
            unknown,
            &EnrollmentId::random(&mut Constant(0xee)).unwrap(),
            NOW
        ),
        Err(PolicyError::NotFound)
    );
}

#[test]
fn owner_actions_cannot_stand_in_for_each_other() {
    let mut host = Host::new("roles");
    let device = host.active_device(1);
    let digest = ObjectDigest::enrollment(&device.view);
    // Approve and revoke share subject and revision; only the action differs.
    let approve = host.command(OwnerAction::ApproveEnrollment, digest, 1, NOW);
    assert_eq!(
        host.store().revoke_device(approve, &device.enrollment, NOW),
        Err(PolicyError::WrongAction)
    );
    let reader = host.reader();
    assert_eq!(
        host.store()
            .owner_enrollment_status(reader.owner(), &device.enrollment, NOW)
            .unwrap()
            .status,
        carrothole::store::EnrollmentStatus::Active
    );

    let grant_spec = http_grant("app.example.com", Consent::Confirm);
    // A confirmation command cannot create a grant.
    let confirm = host.command(
        OwnerAction::ConfirmRequest,
        grant_spec.creation_digest(&device.enrollment),
        1,
        NOW,
    );
    assert_eq!(
        host.store().create_grant(
            confirm,
            &device.enrollment,
            &grant_spec,
            &reserved(),
            NOW,
            &mut Seeded(900)
        ),
        Err(PolicyError::WrongAction)
    );
    // A creation proof names the proposed terms, not a stored grant: it cannot revoke.
    let grant = host.grant(&device, &grant_spec).unwrap();
    let creation = host.command(
        OwnerAction::ChangeGrant,
        grant_spec.creation_digest(&device.enrollment),
        2,
        NOW,
    );
    assert_eq!(
        host.store().revoke_grant(creation, &grant.id, NOW),
        Err(PolicyError::WrongSubject)
    );
    // A grant for one device cannot be created on another with the same proof.
    let second = host.active_device(2);
    let for_first = host.command(
        OwnerAction::ChangeGrant,
        http_grant("other.example.com", Consent::Automatic).creation_digest(&device.enrollment),
        1,
        NOW,
    );
    assert_eq!(
        host.store().create_grant(
            for_first,
            &second.enrollment,
            &http_grant("other.example.com", Consent::Automatic),
            &reserved(),
            NOW,
            &mut Seeded(901)
        ),
        Err(PolicyError::WrongSubject)
    );
}

#[test]
fn stale_revisions_are_rejected_for_every_owner_mutation() {
    let mut host = Host::new("stale");
    let device = host.active_device(1);
    let grant_spec = tcp_grant(2222, 2222, Consent::Confirm);
    // The approval advanced the revision to 1: a command made at 0 is stale.
    let stale = host.command(
        OwnerAction::ChangeGrant,
        grant_spec.creation_digest(&device.enrollment),
        0,
        NOW,
    );
    assert_eq!(
        host.store().create_grant(
            stale,
            &device.enrollment,
            &grant_spec,
            &reserved(),
            NOW,
            &mut Seeded(900)
        ),
        Err(PolicyError::StaleRevision)
    );
    let grant = host.grant(&device, &grant_spec).unwrap();
    assert_eq!(host.revision(&device.enrollment), 2);
    let request = host
        .request(&device, 1, tcp_route(Some(2222), 22), NOW)
        .unwrap();
    assert_eq!(request.status, RequestStatus::Awaiting);
    for (action, subject) in [
        (OwnerAction::ConfirmRequest, request.digest),
        (OwnerAction::ChangeGrant, grant.digest),
        (
            OwnerAction::RevokeEnrollment,
            ObjectDigest::enrollment(&device.view),
        ),
    ] {
        let command = host.command(action, subject, 1, NOW);
        let result = match action {
            OwnerAction::ConfirmRequest => host
                .store()
                .confirm_route(command, &request.id, NOW)
                .map(|_| ()),
            OwnerAction::ChangeGrant => host
                .store()
                .revoke_grant(command, &grant.id, NOW)
                .map(|_| ()),
            _ => host
                .store()
                .revoke_device(command, &device.enrollment, NOW)
                .map(|_| ()),
        };
        assert_eq!(result, Err(PolicyError::StaleRevision));
    }
    assert_eq!(host.revision(&device.enrollment), 2);
    // Simultaneous confirmations: the first advances the revision, the second fails.
    let first = host.command(OwnerAction::ConfirmRequest, request.digest, 2, NOW);
    let second = host.command(OwnerAction::ConfirmRequest, request.digest, 2, NOW);
    let store = Mutex::new(host.store());
    let results: Vec<_> = std::thread::scope(|s| {
        let store = &store;
        let request = &request;
        let handles: Vec<_> = [first, second]
            .into_iter()
            .map(|c| s.spawn(move || store.lock().unwrap().confirm_route(c, &request.id, NOW)))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(results.contains(&Err(PolicyError::StaleRevision)));
}

#[test]
fn a_passkey_revoked_after_verification_cannot_change_policy() {
    let mut host = Host::new("signer");
    let device = host.active_device(1);
    let mut passkey = Passkey::new(40);
    let session = host.passkey_session(&mut passkey);
    let grant_spec = http_grant("app.example.com", Consent::Automatic);
    let command = host.passkey_command(
        &session,
        &mut passkey,
        OwnerAction::ChangeGrant,
        grant_spec.creation_digest(&device.enrollment),
        1,
    );
    // Recovery revokes the passkey after the command was verified.
    host.recover(NOW);
    assert_eq!(
        host.store().create_grant(
            command,
            &device.enrollment,
            &grant_spec,
            &reserved(),
            NOW,
            &mut Seeded(900)
        ),
        Err(PolicyError::SignerRevoked)
    );
    let reader = host.reader();
    assert!(
        host.store()
            .grants(reader.owner(), &device.enrollment, NOW)
            .unwrap()
            .is_empty()
    );
    assert_eq!(host.revision(&device.enrollment), 1);

    // A passkey that is still active authorizes the same change.
    let mut replacement = Passkey::new(41);
    let session = host.passkey_session(&mut replacement);
    let command = host.passkey_command(
        &session,
        &mut replacement,
        OwnerAction::ChangeGrant,
        grant_spec.creation_digest(&device.enrollment),
        1,
    );
    host.store()
        .create_grant(
            command,
            &device.enrollment,
            &grant_spec,
            &reserved(),
            NOW,
            &mut Seeded(901),
        )
        .unwrap();
    let reader = host.reader();
    let audit = host.store().policy_audit(reader.owner()).unwrap();
    assert_eq!(
        audit.last().map(|r| (r.event.as_str(), r.actor.as_str())),
        Some(("grant-created", "passkey"))
    );
}

// ---- Grant terms ----

#[test]
fn grant_terms_are_bounded_exact_and_never_cover_reserved_bindings() {
    for invalid in [
        "*.example.com",
        "App.example.com",
        "app.example.com.",
        "localhost",
        "app..example.com",
        "-app.example.com",
        "app.example.123",
        "app.example.com:80",
        "",
        &format!("{}.example.com", "a".repeat(64)),
    ] {
        assert_eq!(
            Hostname::parse(invalid),
            Err(PolicyError::InvalidName),
            "{invalid}"
        );
    }
    assert!(ServerName::parse("db").is_ok());
    assert_eq!(ServerName::parse("DB"), Err(PolicyError::InvalidName));
    for (low, high) in [(0, 10), (10, 9), (1, 4097)] {
        assert_eq!(PortRange::new(low, high), Err(PolicyError::InvalidPorts));
    }
    assert!(PortRange::new(1, 4096).is_ok());

    let mut host = Host::new("terms");
    let device = host.active_device(1);
    let base = http_grant("app.example.com", Consent::Automatic);
    let cases = [
        (
            GrantSpec {
                quota: 0,
                ..base.clone()
            },
            PolicyError::InvalidQuota,
        ),
        (
            GrantSpec {
                quota: 65,
                ..base.clone()
            },
            PolicyError::InvalidQuota,
        ),
        (
            GrantSpec {
                max_lifetime: 0,
                ..base.clone()
            },
            PolicyError::InvalidLifetime,
        ),
        (
            GrantSpec {
                max_lifetime: MAX_ROUTE_LIFETIME + 1,
                ..base.clone()
            },
            PolicyError::InvalidLifetime,
        ),
        (
            GrantSpec {
                expires_at: NOW,
                ..base.clone()
            },
            PolicyError::InvalidLifetime,
        ),
        (
            GrantSpec {
                expires_at: NOW + 367 * DAY,
                ..base.clone()
            },
            PolicyError::InvalidLifetime,
        ),
        (
            http_grant("carrothole.example.com", Consent::Automatic),
            PolicyError::Reserved,
        ),
        (
            http_grant("example.com", Consent::Automatic),
            PolicyError::Reserved,
        ),
        (
            http_grant("x.carrothole.example.com", Consent::Automatic),
            PolicyError::Reserved,
        ),
        (
            http_grant("accounts.google.com", Consent::Automatic),
            PolicyError::OutsideZone,
        ),
        (
            http_grant("app.other-example.com", Consent::Automatic),
            PolicyError::OutsideZone,
        ),
        (
            tcp_grant(440, 450, Consent::Automatic),
            PolicyError::Reserved,
        ),
        (
            tcp_grant(8443, 8443, Consent::Automatic),
            PolicyError::Reserved,
        ),
        (
            udp_grant(443, 443, Consent::Automatic),
            PolicyError::Reserved,
        ),
    ];
    for (terms, error) in cases {
        assert_eq!(host.grant(&device, &terms).err(), Some(error), "{terms:?}");
    }
    // UDP 8443 is not reserved even though TCP 8443 is.
    host.grant(&device, &udp_grant(8443, 8443, Consent::Automatic))
        .unwrap();
    let reader = host.reader();
    assert_eq!(
        host.store()
            .grants(reader.owner(), &device.enrollment, NOW)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn overlapping_grants_are_rejected_across_enrollments() {
    let mut host = Host::new("overlap");
    let a = host.active_device(1);
    let b = host.active_device(2);
    let web = host
        .grant(&a, &http_grant("app.example.com", Consent::Automatic))
        .unwrap();
    host.grant(&a, &tcp_grant(2000, 2100, Consent::Automatic))
        .unwrap();
    for terms in [
        http_grant("app.example.com", Consent::Confirm),
        tcp_grant(2100, 2200, Consent::Automatic),
        tcp_grant(1900, 2000, Consent::Automatic),
        tcp_grant(2050, 2050, Consent::Automatic),
    ] {
        assert_eq!(host.grant(&b, &terms).err(), Some(PolicyError::Overlap));
        assert_eq!(host.grant(&a, &terms).err(), Some(PolicyError::Overlap));
    }
    // Different protocols and different names do not overlap.
    host.grant(&b, &udp_grant(2000, 2100, Consent::Automatic))
        .unwrap();
    host.grant(&b, &http_grant("api.example.com", Consent::Automatic))
        .unwrap();
    // A revoked grant frees its scope for someone else.
    host.revoke_grant(&a, &web, NOW);
    host.grant(&b, &http_grant("app.example.com", Consent::Automatic))
        .unwrap();

    // The schema refuses an overlapping grant written directly.
    host.state = None;
    let conn = raw(&host.database());
    rejected(
        conn.execute(
            "INSERT INTO grants (id, enrollment, revision, status, protocol, port_low,
                 port_high, consent, private_network, persistent, max_lifetime, quota,
                 created_at, expires_at)
             VALUES (zeroblob(16), ?1, 1, 'active', 'tcp', 2100, 2100, 'automatic', 0, 0,
                 60, 1, 1, 2)",
            [b.enrollment.as_bytes().as_slice()],
        ),
        "overlapping grant",
    );
}

#[test]
fn grants_per_enrollment_are_bounded() {
    let mut host = Host::new("limit");
    let device = host.active_device(1);
    for i in 0..MAX_GRANTS as u16 {
        host.grant(
            &device,
            &tcp_grant(10_000 + i, 10_000 + i, Consent::Automatic),
        )
        .unwrap();
    }
    assert_eq!(
        host.grant(&device, &tcp_grant(20_000, 20_000, Consent::Automatic))
            .err(),
        Some(PolicyError::GrantLimit)
    );
    // Another enrollment has its own limit.
    let other = host.active_device(2);
    host.grant(&other, &tcp_grant(20_000, 20_000, Consent::Automatic))
        .unwrap();
}

// ---- Route requests ----

#[test]
fn automatic_grants_approve_exact_requests_and_confirmation_grants_wait() {
    let mut host = Host::new("decide");
    let device = host.active_device(1);
    let web = host
        .grant(&device, &http_grant("app.example.com", Consent::Automatic))
        .unwrap();
    let ssh = host
        .grant(&device, &tcp_grant(2222, 2222, Consent::Confirm))
        .unwrap();

    let auto = host
        .request(&device, 1, http_route(Some("app.example.com"), 3000), NOW)
        .unwrap();
    assert_eq!(auto.status, RequestStatus::Approved);
    assert_eq!(auto.grant, web.id);
    assert_eq!(auto.expires_at, NOW + 600);
    assert_eq!(auto.confirm_by, None);
    let decision = host.authorization(&auto.id, NOW).unwrap();
    assert_eq!(decision.version(), DECISION_VERSION);
    assert_eq!(decision.request(), &auto.id);
    assert_eq!(decision.digest(), &auto.digest);
    assert_eq!(decision.enrollment(), &device.enrollment);
    assert_eq!(decision.grant(), &web.id);
    assert_eq!(decision.policy_revision(), 3);
    assert_eq!(
        decision.public(),
        &PublicBinding::Http(name("app.example.com"))
    );
    assert_eq!(
        decision.destination(),
        &Destination::Http(addr("127.0.0.1:3000"))
    );
    assert!(!decision.persistent());
    assert_eq!(decision.expires_at(), NOW + 600);

    let pending = host
        .request(&device, 2, tcp_route(Some(2222), 22), NOW)
        .unwrap();
    assert_eq!(pending.status, RequestStatus::Awaiting);
    assert_eq!(pending.grant, ssh.id);
    assert_eq!(pending.confirm_by, Some(NOW + 600));
    assert_eq!(
        host.authorization(&pending.id, NOW),
        Err(PolicyError::NotActive)
    );
    let decision = host.confirm(&device, &pending, NOW + 1).unwrap();
    assert_eq!(decision.request(), &pending.id);
    assert_eq!(decision.public(), &PublicBinding::Tcp(port(2222)));
    assert_eq!(
        decision.destination(),
        &Destination::Tcp(addr("127.0.0.1:22"))
    );
    assert_eq!(host.authorization(&pending.id, NOW + 1), Ok(decision));
    assert_eq!(
        host.confirm(&device, &pending, NOW + 1),
        Err(PolicyError::AlreadyDecided)
    );
    // The device sees its own decision.
    let mine = host
        .store()
        .device_route_request(&device.public, &device.enrollment, &pending.id, NOW + 1)
        .unwrap();
    assert_eq!(mine.status, RequestStatus::Approved);
}

#[test]
fn a_confirmation_binds_exactly_one_request() {
    let mut host = Host::new("bind");
    let device = host.active_device(1);
    host.grant(&device, &tcp_grant(3000, 3010, Consent::Confirm))
        .unwrap();
    let a = host
        .request(&device, 1, tcp_route(Some(3000), 22), NOW)
        .unwrap();
    let b = host
        .request(&device, 2, tcp_route(Some(3001), 23), NOW)
        .unwrap();
    assert_ne!(a.digest, b.digest);
    let revision = host.revision(&device.enrollment);
    // A proof for request A cannot confirm request B (target substitution).
    let for_a = host.command(OwnerAction::ConfirmRequest, a.digest, revision, NOW);
    assert_eq!(
        host.store().confirm_route(for_a, &b.id, NOW),
        Err(PolicyError::WrongSubject)
    );
    let deny_a = host.command(OwnerAction::DenyRequest, a.digest, revision, NOW);
    assert_eq!(
        host.store().deny_route(deny_a, &b.id, NOW),
        Err(PolicyError::WrongSubject)
    );
    assert_eq!(host.authorization(&b.id, NOW), Err(PolicyError::NotActive));
    host.confirm(&device, &a, NOW).unwrap();
    assert_eq!(host.authorization(&b.id, NOW), Err(PolicyError::NotActive));
}

#[test]
fn owner_denial_is_terminal_and_advances_the_current_enrollment_revision() {
    let mut host = Host::new("owner-denial");
    let device = host.active_device(3);
    host.grant(&device, &tcp_grant(3100, 3109, Consent::Confirm))
        .unwrap();
    let pending = host
        .request(&device, 1, tcp_route(Some(3100), 22), NOW)
        .unwrap();
    let revision = host.revision(&device.enrollment);
    let denial = host.command(OwnerAction::DenyRequest, pending.digest, revision, NOW);
    let denied = host
        .store()
        .deny_route(denial, &pending.id, NOW + 1)
        .unwrap();
    assert_eq!(denied.status, RequestStatus::Denied);
    assert_eq!(host.revision(&device.enrollment), revision + 1);
    assert_eq!(
        host.authorization(&pending.id, NOW + 1),
        Err(PolicyError::AlreadyDecided)
    );
    assert_eq!(
        host.store()
            .device_route_request(&device.public, &device.enrollment, &pending.id, NOW + 1)
            .unwrap()
            .status,
        RequestStatus::Denied
    );

    let stale_confirmation = host.command(
        OwnerAction::ConfirmRequest,
        pending.digest,
        revision,
        NOW + 2,
    );
    assert_eq!(
        host.store()
            .confirm_route(stale_confirmation, &pending.id, NOW + 2),
        Err(PolicyError::StaleRevision)
    );
    let repeated_denial = host.command(
        OwnerAction::DenyRequest,
        pending.digest,
        revision + 1,
        NOW + 2,
    );
    assert_eq!(
        host.store()
            .deny_route(repeated_denial, &pending.id, NOW + 2),
        Err(PolicyError::AlreadyDecided)
    );

    let reader = host.reader();
    let events = host.store().policy_audit(reader.owner()).unwrap();
    assert_eq!(
        events.last().map(|event| event.event.as_str()),
        Some("route-denied")
    );
}

#[test]
fn requests_outside_a_grant_are_denied() {
    let mut host = Host::new("deny");
    let device = host.active_device(1);
    host.grant(&device, &http_grant("app.example.com", Consent::Automatic))
        .unwrap();
    host.grant(&device, &tcp_grant(4000, 4009, Consent::Automatic))
        .unwrap();
    let cases = [
        (
            http_route(Some("api.example.com"), 3000),
            PolicyError::NoGrant,
        ),
        (tcp_route(Some(4010), 22), PolicyError::NoGrant),
        (udp_route(Some(4000), 53), PolicyError::NoGrant),
        (udp_route(None, 53), PolicyError::NoGrant),
        (
            RouteSpec {
                persistent: true,
                ..tcp_route(Some(4000), 22)
            },
            PolicyError::PersistentNotGranted,
        ),
        (
            RouteSpec {
                lifetime: 3601,
                ..tcp_route(Some(4000), 22)
            },
            PolicyError::InvalidLifetime,
        ),
        (
            RouteSpec {
                lifetime: 0,
                ..tcp_route(Some(4000), 22)
            },
            PolicyError::InvalidLifetime,
        ),
        (
            RouteSpec {
                destination: Destination::Tcp(addr("127.0.0.1:22")),
                ..http_route(Some("app.example.com"), 3000)
            },
            PolicyError::ProtocolMismatch,
        ),
        (
            RouteSpec {
                destination: Destination::Http(addr("127.0.0.1:3000")),
                ..tcp_route(Some(4000), 22)
            },
            PolicyError::ProtocolMismatch,
        ),
        (
            RouteSpec {
                destination: Destination::Tcp(addr("127.0.0.1:0")),
                ..tcp_route(Some(4000), 22)
            },
            PolicyError::InvalidDestination,
        ),
    ];
    for (n, (route, error)) in cases.into_iter().enumerate() {
        assert_eq!(
            host.request(&device, n as u8 + 1, route.clone(), NOW),
            Err(error),
            "{route:?}"
        );
    }
    // A grant whose scope later became reserved cannot be used.
    let mut ids = Seeded(5000);
    let reserved_now = reserved().reserve_name(name("app.example.com"));
    assert_eq!(
        host.store().request_route(
            &device.public,
            &device.enrollment,
            &op(99),
            http_route(Some("app.example.com"), 3000),
            &reserved_now,
            NOW,
            &mut ids
        ),
        Err(PolicyError::Reserved)
    );
    // An explicitly requested TCP or UDP port that is now reserved is refused too.
    host.grant(&device, &tcp_grant(4100, 4110, Consent::Automatic))
        .unwrap();
    let reserved_port = Reserved::new(
        name("example.com"),
        name("carrothole.example.com"),
        vec![port(4105)],
        vec![],
    );
    assert_eq!(
        host.store().request_route(
            &device.public,
            &device.enrollment,
            &op(98),
            tcp_route(Some(4105), 22),
            &reserved_port,
            NOW,
            &mut ids
        ),
        Err(PolicyError::Reserved)
    );
}

#[test]
fn private_network_destinations_need_consent_and_a_permitting_grant() {
    let mut host = Host::new("private");
    let device = host.active_device(1);
    host.grant(&device, &tcp_grant(5000, 5000, Consent::Automatic))
        .unwrap();
    let route = |address: &str, private_network: bool| RouteSpec {
        destination: Destination::Tcp(addr(address)),
        private_network,
        ..tcp_route(Some(5000), 1)
    };
    let cases = [
        ("10.0.0.5:5432", false, PolicyError::PrivateNetworkConsent),
        ("[fd00::1]:5432", false, PolicyError::PrivateNetworkConsent),
        (
            "[::ffff:10.0.0.5]:5432",
            false,
            PolicyError::PrivateNetworkConsent,
        ),
        ("127.0.0.1:5432", true, PolicyError::InvalidDestination),
        ("169.254.169.254:80", true, PolicyError::InvalidDestination),
        ("169.254.169.254:80", false, PolicyError::InvalidDestination),
        ("192.0.2.1:22", true, PolicyError::InvalidDestination),
        ("8.8.8.8:53", false, PolicyError::InvalidDestination),
        ("0.0.0.0:22", false, PolicyError::InvalidDestination),
        ("[::]:22", false, PolicyError::InvalidDestination),
        ("224.0.0.1:22", true, PolicyError::InvalidDestination),
        ("10.0.0.5:5432", true, PolicyError::PrivateNetworkNotGranted),
        // AWS IPv6 instance metadata sits inside fc00::/7 and is never routable.
        ("[fd00:ec2::254]:80", true, PolicyError::InvalidDestination),
        ("[fd00:ec2::254]:80", false, PolicyError::InvalidDestination),
        // Scope IDs and flow labels are host-local; they are refused, not stored.
        ("[fd00::1%5]:5432", true, PolicyError::InvalidDestination),
        ("[::1%3]:22", false, PolicyError::InvalidDestination),
    ];
    for (n, (address, consent, error)) in cases.into_iter().enumerate() {
        assert_eq!(
            host.request(&device, n as u8 + 1, route(address, consent), NOW),
            Err(error),
            "{address} {consent}"
        );
    }
    // IPv4-mapped loopback is loopback, stored in its IPv4 form.
    let mapped = host
        .request(&device, 50, route("[::ffff:127.0.0.1]:5432", false), NOW)
        .unwrap();
    assert_eq!(mapped.destination, Destination::Tcp(addr("127.0.0.1:5432")));
    host.store()
        .release_route(&device.public, &device.enrollment, &mapped.id, NOW)
        .unwrap();

    // A grant that permits private networks still needs per-request consent.
    let lan = host.active_device(2);
    host.grant(
        &lan,
        &GrantSpec {
            private_network: true,
            ..tcp_grant(5001, 5001, Consent::Automatic)
        },
    )
    .unwrap();
    let lan_route = |private_network| RouteSpec {
        destination: Destination::Tcp(addr("10.0.0.5:5432")),
        private_network,
        ..tcp_route(Some(5001), 1)
    };
    assert_eq!(
        host.request(&lan, 1, lan_route(false), NOW),
        Err(PolicyError::PrivateNetworkConsent)
    );
    // Even a permitting grant with consent cannot reach instance metadata.
    assert_eq!(
        host.request(
            &lan,
            3,
            RouteSpec {
                destination: Destination::Tcp(addr("[fd00:ec2::254]:80")),
                ..lan_route(true)
            },
            NOW
        ),
        Err(PolicyError::InvalidDestination)
    );
    let approved = host.request(&lan, 2, lan_route(true), NOW).unwrap();
    assert!(approved.private_network);
    assert_eq!(approved.status, RequestStatus::Approved);
}

#[test]
fn https_destinations_bind_server_name_and_trust_root() {
    let mut host = Host::new("https");
    let device = host.active_device(1);
    host.grant(&device, &http_grant("app.example.com", Consent::Automatic))
        .unwrap();
    let https = |root: u8, server: &str| RouteSpec {
        destination: Destination::Https {
            address: addr("127.0.0.1:8443"),
            server_name: ServerName::parse(server).unwrap(),
            trust_root: TrustRoot([root; 32]),
        },
        ..http_route(Some("app.example.com"), 1)
    };
    let view = host
        .request(&device, 1, https(1, "app.internal"), NOW)
        .unwrap();
    assert_eq!(view.destination, https(1, "app.internal").destination);
    let decision = host.authorization(&view.id, NOW).unwrap();
    assert_eq!(
        decision.destination(),
        &https(1, "app.internal").destination
    );
    // Replaying the operation with another trust root, server name or scheme is a
    // conflict, never a substitution.
    for changed in [
        https(2, "app.internal"),
        https(1, "other.internal"),
        http_route(Some("app.example.com"), 8443),
    ] {
        assert_eq!(
            host.request(&device, 1, changed, NOW),
            Err(PolicyError::Conflict)
        );
    }
    assert_eq!(host.authorization(&view.id, NOW), Ok(decision));
}

#[test]
fn replayed_operations_are_idempotent_and_reject_changed_targets() {
    let mut host = Host::new("replay");
    let device = host.active_device(1);
    host.grant(
        &device,
        &GrantSpec {
            quota: 1,
            ..tcp_grant(6000, 6009, Consent::Automatic)
        },
    )
    .unwrap();
    let first = host.request(&device, 1, tcp_route(None, 22), NOW).unwrap();
    let reader = host.reader();
    let audited = host.store().policy_audit(reader.owner()).unwrap().len();
    // Exact replay (even of an allocation request) returns the same request and
    // consumes no further quota.
    let again = host
        .request(&device, 1, tcp_route(None, 22), NOW + 5)
        .unwrap();
    assert_eq!(again.id, first.id);
    assert_eq!(again.public, first.public);
    assert_eq!(
        host.store().policy_audit(reader.owner()).unwrap().len(),
        audited
    );
    for changed in [
        tcp_route(None, 23),
        tcp_route(Some(6001), 22),
        RouteSpec {
            lifetime: 601,
            ..tcp_route(None, 22)
        },
        RouteSpec {
            destination: Destination::Tcp(addr("[::1]:22")),
            ..tcp_route(None, 22)
        },
    ] {
        assert_eq!(
            host.request(&device, 1, changed, NOW),
            Err(PolicyError::Conflict)
        );
    }
    assert_eq!(
        host.request(&device, 2, tcp_route(None, 22), NOW),
        Err(PolicyError::QuotaExceeded)
    );
}

#[test]
fn quotas_bound_open_requests_under_contention() {
    let mut host = Host::new("quota");
    let device = host.active_device(1);
    host.grant(
        &device,
        &GrantSpec {
            quota: 3,
            ..tcp_grant(7000, 7099, Consent::Automatic)
        },
    )
    .unwrap();
    let store = Mutex::new(host.store());
    let results: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..8u8)
            .map(|n| {
                let store = &store;
                let device = &device;
                s.spawn(move || {
                    store.lock().unwrap().request_route(
                        &device.public,
                        &device.enrollment,
                        &op(n + 1),
                        tcp_route(None, 22),
                        &reserved(),
                        NOW,
                        &mut Seeded(u32::from(n) * 1000),
                    )
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let approved: Vec<_> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
    assert_eq!(approved.len(), 3);
    assert_eq!(
        results
            .iter()
            .filter(|r| r == &&Err(PolicyError::QuotaExceeded))
            .count(),
        5
    );
    // Released capacity can be used again.
    let freed = approved[0].id;
    host.store()
        .release_route(&device.public, &device.enrollment, &freed, NOW)
        .unwrap();
    assert_eq!(
        host.request(&device, 20, tcp_route(None, 22), NOW)
            .unwrap()
            .status,
        RequestStatus::Approved
    );
    assert_eq!(
        host.request(&device, 21, tcp_route(None, 22), NOW),
        Err(PolicyError::QuotaExceeded)
    );
}

#[test]
fn allocation_draws_only_from_the_granted_pool() {
    let mut host = Host::new("pool");
    let device = host.active_device(1);
    host.grant(
        &device,
        &GrantSpec {
            quota: 8,
            ..tcp_grant(5000, 5003, Consent::Automatic)
        },
    )
    .unwrap();
    // Configuration reserved 5001 after the grant: allocation skips it.
    let reserved_now = Reserved::new(
        name("example.com"),
        name("carrothole.example.com"),
        vec![port(5001)],
        vec![],
    );
    let mut allocated = Vec::new();
    for n in 1..=3u8 {
        let view = host
            .store()
            .request_route(
                &device.public,
                &device.enrollment,
                &op(n),
                tcp_route(None, 22),
                &reserved_now,
                NOW,
                &mut Seeded(u32::from(n) * 7),
            )
            .unwrap();
        let PublicBinding::Tcp(p) = view.public else {
            panic!("not tcp")
        };
        allocated.push(p.get());
    }
    allocated.sort_unstable();
    assert_eq!(allocated, [5000, 5002, 5003]);
    assert_eq!(
        host.store().request_route(
            &device.public,
            &device.enrollment,
            &op(4),
            tcp_route(None, 22),
            &reserved_now,
            NOW,
            &mut Seeded(4)
        ),
        Err(PolicyError::PoolExhausted)
    );
    // An explicit port already held by an open request is refused.
    assert_eq!(
        host.request(&device, 5, tcp_route(Some(5000), 23), NOW),
        Err(PolicyError::BindingInUse)
    );

    // UDP and TCP with the same number are independent bindings.
    host.grant(&device, &udp_grant(5000, 5000, Consent::Automatic))
        .unwrap();
    assert_eq!(
        host.request(&device, 6, udp_route(None, 53), NOW)
            .unwrap()
            .public,
        PublicBinding::Udp(port(5000))
    );

    // An omitted name uses the single granted web name; two names are ambiguous.
    host.grant(&device, &http_grant("app.example.com", Consent::Automatic))
        .unwrap();
    let web = host
        .request(&device, 7, http_route(None, 3000), NOW)
        .unwrap();
    assert_eq!(web.public, PublicBinding::Http(name("app.example.com")));
    assert_eq!(
        host.request(&device, 8, http_route(Some("app.example.com"), 3001), NOW),
        Err(PolicyError::BindingInUse)
    );
    host.grant(&device, &http_grant("api.example.com", Consent::Automatic))
        .unwrap();
    assert_eq!(
        host.request(&device, 9, http_route(None, 3000), NOW),
        Err(PolicyError::Ambiguous)
    );
}

// ---- Revocation, expiry and lifecycle ----

#[test]
fn revocation_wins_against_delayed_confirmation_session_issuance_and_provisioning() {
    let mut host = Host::new("revoke");
    let device = host.active_device(1);
    host.grant(&device, &http_grant("app.example.com", Consent::Automatic))
        .unwrap();
    host.grant(&device, &tcp_grant(2222, 2222, Consent::Confirm))
        .unwrap();
    let live = host
        .request(&device, 1, http_route(Some("app.example.com"), 3000), NOW)
        .unwrap();
    let pending = host
        .request(&device, 2, tcp_route(Some(2222), 22), NOW)
        .unwrap();
    let decision = host.authorization(&live.id, NOW).unwrap();
    // The owner verified a confirmation before the revocation landed.
    let revision = host.revision(&device.enrollment);
    let delayed = host.command(OwnerAction::ConfirmRequest, pending.digest, revision, NOW);

    host.revoke(&device, NOW + 1);

    assert!(
        host.store()
            .confirm_route(delayed, &pending.id, NOW + 2)
            .is_err()
    );
    // Session issuance and a provisioning callback recheck inside their own
    // transactions and fail.
    let checked: Result<Authorization, PolicyError> = host
        .store()
        .transaction(|tx| check_authorization(tx, &decision, NOW + 2));
    assert_eq!(checked, Err(PolicyError::Revoked));
    assert_eq!(
        host.authorization(&live.id, NOW + 2),
        Err(PolicyError::Revoked)
    );
    assert_eq!(
        host.authorization(&pending.id, NOW + 2),
        Err(PolicyError::Revoked)
    );
    let reader = host.reader();
    let requests = host
        .store()
        .route_requests(reader.owner(), &device.enrollment, NOW + 2)
        .unwrap();
    assert!(requests.iter().all(|r| r.status == RequestStatus::Revoked));
    let grants = host
        .store()
        .grants(reader.owner(), &device.enrollment, NOW + 2)
        .unwrap();
    assert!(grants.iter().all(|g| g.status == GrantStatus::Revoked));
    // Disconnect and cleanup of the live route were queued in the same transaction.
    let work = host.store().policy_work().unwrap();
    let kinds: Vec<_> = work.iter().map(|w| (w.kind, w.request)).collect();
    assert!(kinds.contains(&(WorkKind::Disconnect, None)));
    assert!(kinds.contains(&(WorkKind::Cleanup, Some(live.id))));
    assert!(!kinds.contains(&(WorkKind::Cleanup, Some(pending.id))));
    assert_eq!(
        host.request(
            &device,
            3,
            http_route(Some("app.example.com"), 3000),
            NOW + 2
        ),
        Err(PolicyError::Revoked)
    );
    for item in &work {
        host.store().complete_policy_work(item.seq).unwrap();
        host.store().complete_policy_work(item.seq).unwrap();
    }
    assert!(host.store().policy_work().unwrap().is_empty());
}

#[test]
fn revocation_racing_confirmation_never_leaves_an_authorization() {
    for revoke_first in [false, true] {
        let mut host = Host::new("race");
        let device = host.active_device(1);
        host.grant(&device, &tcp_grant(2222, 2222, Consent::Confirm))
            .unwrap();
        let pending = host
            .request(&device, 1, tcp_route(Some(2222), 22), NOW)
            .unwrap();
        let revision = host.revision(&device.enrollment);
        let confirm = host.command(OwnerAction::ConfirmRequest, pending.digest, revision, NOW);
        let revoke = host.command(
            OwnerAction::RevokeEnrollment,
            ObjectDigest::enrollment(&device.view),
            revision,
            NOW,
        );
        let store = Mutex::new(host.store());
        let gate = std::sync::Barrier::new(2);
        let (confirmed, revoked) = std::thread::scope(|s| {
            let (store, gate, pending, device) = (&store, &gate, &pending, &device);
            let c = s.spawn(move || {
                gate.wait();
                if revoke_first {
                    std::thread::sleep(Duration::from_millis(20));
                }
                store
                    .lock()
                    .unwrap()
                    .confirm_route(confirm, &pending.id, NOW)
            });
            let r = s.spawn(move || {
                gate.wait();
                if !revoke_first {
                    std::thread::sleep(Duration::from_millis(20));
                }
                store
                    .lock()
                    .unwrap()
                    .revoke_device(revoke, &device.enrollment, NOW)
            });
            (c.join().unwrap(), r.join().unwrap())
        });
        // Exactly one owner mutation wins at this revision; whichever it is, the
        // revocation is terminal and no authorization survives it.
        assert!(confirmed.is_ok() != revoked.is_ok());
        if revoked.is_err() {
            host.revoke(&device, NOW + 1);
        }
        assert_eq!(
            host.authorization(&pending.id, NOW + 1),
            Err(PolicyError::Revoked)
        );
    }
}

#[test]
fn revoking_a_grant_ends_only_its_own_requests() {
    let mut host = Host::new("grant-revoke");
    let device = host.active_device(1);
    let web = host
        .grant(&device, &http_grant("app.example.com", Consent::Automatic))
        .unwrap();
    host.grant(&device, &tcp_grant(2222, 2222, Consent::Automatic))
        .unwrap();
    let a = host
        .request(&device, 1, http_route(Some("app.example.com"), 3000), NOW)
        .unwrap();
    let b = host
        .request(&device, 2, tcp_route(Some(2222), 22), NOW)
        .unwrap();
    host.revoke_grant(&device, &web, NOW + 1);
    assert_eq!(
        host.authorization(&a.id, NOW + 1),
        Err(PolicyError::Revoked)
    );
    assert!(host.authorization(&b.id, NOW + 1).is_ok());
    let work = host.store().policy_work().unwrap();
    assert_eq!(work.len(), 1);
    assert_eq!(
        (work[0].kind, work[0].request),
        (WorkKind::Cleanup, Some(a.id))
    );
    assert_eq!(
        host.request(
            &device,
            3,
            http_route(Some("app.example.com"), 3000),
            NOW + 1
        ),
        Err(PolicyError::NoGrant)
    );
    // Revoking it again is refused; the revision did not move.
    let revision = host.revision(&device.enrollment);
    let again = host.command(OwnerAction::ChangeGrant, web.digest, revision, NOW + 1);
    assert_eq!(
        host.store().revoke_grant(again, &web.id, NOW + 1),
        Err(PolicyError::Revoked)
    );
    assert_eq!(host.revision(&device.enrollment), revision);
}

#[test]
fn expiry_is_exclusive_and_time_cannot_revive_anything() {
    let mut host = Host::new("expiry");
    let device = host.active_device(1);
    let grant_end = NOW + 1000;
    host.grant(
        &device,
        &GrantSpec {
            expires_at: grant_end,
            ..tcp_grant(2222, 2223, Consent::Confirm)
        },
    )
    .unwrap();
    host.grant(
        &device,
        &GrantSpec {
            expires_at: grant_end,
            max_lifetime: 3000,
            ..http_grant("app.example.com", Consent::Automatic)
        },
    )
    .unwrap();
    // A route never outlives its grant.
    let web = host
        .request(
            &device,
            1,
            RouteSpec {
                lifetime: 3000,
                ..http_route(Some("app.example.com"), 3000)
            },
            NOW,
        )
        .unwrap();
    assert_eq!(web.expires_at, grant_end);
    assert!(host.authorization(&web.id, grant_end - 1).is_ok());
    assert_eq!(
        host.authorization(&web.id, grant_end),
        Err(PolicyError::Expired)
    );

    // A confirmation window ends exclusively at confirm_by.
    let pending = host
        .request(&device, 2, tcp_route(Some(2222), 22), NOW)
        .unwrap();
    let confirm_by = pending.confirm_by.unwrap();
    assert_eq!(confirm_by, NOW + CONFIRMATION_WINDOW.min(600));
    assert_eq!(
        host.confirm(&device, &pending, confirm_by),
        Err(PolicyError::Expired)
    );
    let fresh = host
        .request(&device, 3, tcp_route(Some(2223), 23), NOW + 10)
        .unwrap();
    assert!(host.confirm(&device, &fresh, NOW + 10 + 599).is_ok());

    // After the grant expires, a write sweeps it; the name is free for another device
    // and an earlier clock reading cannot revive anything.
    let other = host.active_device(2);
    assert_eq!(
        host.request(&device, 4, tcp_route(Some(2222), 22), grant_end),
        Err(PolicyError::NoGrant)
    );
    let reader = host.reader();
    assert!(
        host.store()
            .grants(reader.owner(), &device.enrollment, grant_end)
            .unwrap()
            .iter()
            .all(|g| g.status == GrantStatus::Expired)
    );
    let revision = host.revision(&other.enrollment);
    let terms = GrantSpec {
        expires_at: grant_end + DAY,
        ..http_grant("app.example.com", Consent::Automatic)
    };
    let command = host.command(
        OwnerAction::ChangeGrant,
        terms.creation_digest(&other.enrollment),
        revision,
        grant_end,
    );
    host.store()
        .create_grant(
            command,
            &other.enrollment,
            &terms,
            &reserved(),
            grant_end,
            &mut Seeded(801),
        )
        .unwrap();
    assert_eq!(
        host.authorization(&fresh.id, NOW + 20),
        Err(PolicyError::Expired)
    );
    assert_eq!(
        host.request(
            &device,
            5,
            http_route(Some("app.example.com"), 3000),
            NOW + 20
        ),
        Err(PolicyError::NoGrant)
    );
}

#[test]
fn schema_enforces_terminal_states_and_immutable_terms() {
    let mut host = Host::new("schema");
    let device = host.active_device(1);
    let pending_device = host.enroll(2, NOW);
    let web = host
        .grant(&device, &http_grant("app.example.com", Consent::Automatic))
        .unwrap();
    let live = host
        .grant(&device, &tcp_grant(2222, 2222, Consent::Automatic))
        .unwrap();
    let revoked = host
        .request(&device, 1, http_route(Some("app.example.com"), 3000), NOW)
        .unwrap();
    let approved = host
        .request(&device, 2, tcp_route(Some(2222), 22), NOW)
        .unwrap();
    host.revoke_grant(&device, &web, NOW);
    host.state = None;
    let conn = raw(&host.database());
    let id = |bytes: &[u8]| bytes.to_vec();

    for status in ["approved", "awaiting", "expired", "released"] {
        rejected(
            conn.execute(
                "UPDATE route_requests SET status = ?1 WHERE id = ?2",
                rusqlite::params![status, id(revoked.id.as_bytes())],
            ),
            "route request state is terminal",
        );
    }
    rejected(
        conn.execute(
            "UPDATE route_requests SET status = 'awaiting' WHERE id = ?1",
            [id(approved.id.as_bytes())],
        ),
        "route request state is terminal",
    );
    rejected(
        conn.execute(
            "UPDATE route_requests SET port = 23 WHERE id = ?1",
            [id(approved.id.as_bytes())],
        ),
        "route requests are immutable",
    );
    rejected(
        conn.execute(
            "DELETE FROM route_requests WHERE id = ?1",
            [id(approved.id.as_bytes())],
        ),
        "open route requests cannot be deleted",
    );
    for status in ["active", "expired"] {
        rejected(
            conn.execute(
                "UPDATE grants SET status = ?1, ended_revision = NULL WHERE id = ?2",
                rusqlite::params![status, id(web.id.as_bytes())],
            ),
            "grant state is terminal",
        );
    }
    rejected(
        conn.execute(
            "UPDATE grants SET port_high = 3000 WHERE id = ?1",
            [id(live.id.as_bytes())],
        ),
        "grant terms are immutable",
    );
    rejected(
        conn.execute("DELETE FROM grants WHERE id = ?1", [id(live.id.as_bytes())]),
        "grants are ended, never deleted",
    );
    rejected(
        conn.execute(
            "UPDATE enrollments SET revision = revision - 1 WHERE id = ?1",
            [id(device.enrollment.as_bytes())],
        ),
        "enrollment revision must advance by one",
    );
    rejected(
        conn.execute(
            "UPDATE enrollments SET status = 'revoked' WHERE id = ?1",
            [id(device.enrollment.as_bytes())],
        ),
        "enrollment status change must advance its revision",
    );
    rejected(
        conn.execute(
            "INSERT INTO grants (id, enrollment, revision, status, protocol, hostname,
                 consent, private_network, persistent, max_lifetime, quota, created_at,
                 expires_at)
             VALUES (zeroblob(16), ?1, 1, 'active', 'http', 'new.example.com', 'automatic',
                 0, 0, 60, 1, 1, 2)",
            [id(pending_device.enrollment.as_bytes())],
        ),
        "grants require an active enrollment",
    );
    rejected(
        conn.execute("UPDATE policy_audit SET event = 'x'", []),
        "audit records are append-only",
    );
    // A request copied onto a revoked grant is refused.
    rejected(
        conn.execute(
            "INSERT INTO route_requests SELECT zeroblob(16), zeroblob(32), enrollment,
                 grant_id, zeroblob(16), intent, policy_revision, protocol, hostname,
                 public_port, scheme, address, port, server_name, trust_root,
                 private_network, persistent, lifetime, 'approved', created_at, confirm_by,
                 expires_at, 0 FROM route_requests WHERE id = ?1",
            [id(revoked.id.as_bytes())],
        ),
        "route requests require an active grant",
    );
    // Revocation through SQL still cascades to grants, requests and work.
    conn.execute(
        "UPDATE enrollments SET status = 'revoked', revision = revision + 1 WHERE id = ?1",
        [id(device.enrollment.as_bytes())],
    )
    .unwrap();
    let open: i64 = conn
        .query_row(
            "SELECT count(*) FROM route_requests WHERE status IN ('awaiting', 'approved')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(open, 0);
    let disconnects: i64 = conn
        .query_row(
            "SELECT count(*) FROM policy_work WHERE kind = 'disconnect'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(disconnects, 1);
}

#[test]
fn policy_survives_restart() {
    let mut host = Host::new("restart");
    let device = host.active_device(1);
    host.grant(&device, &http_grant("app.example.com", Consent::Automatic))
        .unwrap();
    let ssh = host
        .grant(&device, &tcp_grant(2222, 2222, Consent::Automatic))
        .unwrap();
    let web = host
        .request(&device, 1, http_route(Some("app.example.com"), 3000), NOW)
        .unwrap();
    let tcp = host
        .request(&device, 2, tcp_route(Some(2222), 22), NOW)
        .unwrap();
    let decision = host.authorization(&web.id, NOW).unwrap();
    host.revoke_grant(&device, &ssh, NOW);

    host.restart();
    assert_eq!(host.store().schema_version(), Ok(8));
    // Unchanged except for the enrollment revision it was read at.
    let reread = host.authorization(&web.id, NOW + 1).unwrap();
    assert_eq!(reread.policy_revision(), 4);
    let fresh = host
        .store()
        .transaction(|tx| check_authorization(tx, &decision, NOW + 1))
        .unwrap();
    assert_eq!(fresh, reread);
    assert_eq!(
        host.authorization(&tcp.id, NOW + 1),
        Err(PolicyError::Revoked)
    );
    let work = host.store().policy_work().unwrap();
    assert_eq!(
        (work[0].kind, work[0].request),
        (WorkKind::Cleanup, Some(tcp.id))
    );
    // A replay after restart is still idempotent.
    assert_eq!(
        host.request(
            &device,
            1,
            http_route(Some("app.example.com"), 3000),
            NOW + 1
        )
        .unwrap()
        .id,
        web.id
    );
    assert_eq!(host.revision(&device.enrollment), 4);
}

#[test]
fn a_version_two_database_upgrades_with_zero_revisions() {
    let dir = TempDir::new("upgrade");
    let path = dir.0.join("host.sqlite3");
    let host = public(&HostIdentity::from_seed(&zeroize::Zeroizing::new([40; SEED_LEN])).unwrap());
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(include_str!("../src/store/v1.sql"))
            .unwrap();
        conn.execute_batch(include_str!("../src/store/v2.sql"))
            .unwrap();
        conn.pragma_update(None, "user_version", 2).unwrap();
        conn.execute(
            "INSERT INTO host_identity (singleton, public_key) VALUES (1, ?1)",
            [host.as_bytes().as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO enrollments (id, public_key, label, status, created_at)
             VALUES (zeroblob(16), ?1, 'laptop', 'active', 1)",
            [[3u8; carrothole::identity::PUBLIC_KEY_LEN].as_slice()],
        )
        .unwrap();
    }
    let store = Store::open(&path, &host, BUSY).unwrap();
    assert_eq!(store.schema_version(), Ok(8));
    drop(store);
    let revision: i64 = raw(&path)
        .query_row("SELECT revision FROM enrollments", [], |r| r.get(0))
        .unwrap();
    assert_eq!(revision, 0);
}

// ---- Device identity and exposure ----

#[test]
fn a_device_cannot_act_on_another_enrollment() {
    let mut host = Host::new("identity");
    let a = host.active_device(1);
    let b = host.active_device(2);
    host.grant(&a, &http_grant("app.example.com", Consent::Automatic))
        .unwrap();
    let mine = host
        .request(&a, 1, http_route(Some("app.example.com"), 3000), NOW)
        .unwrap();
    let mut ids = Seeded(600);
    // B's key naming A's enrollment is indistinguishable from an unknown one.
    assert_eq!(
        host.store().request_route(
            &b.public,
            &a.enrollment,
            &op(2),
            http_route(Some("app.example.com"), 3000),
            &reserved(),
            NOW,
            &mut ids
        ),
        Err(PolicyError::NotFound)
    );
    assert_eq!(
        host.store()
            .release_route(&b.public, &a.enrollment, &mine.id, NOW),
        Err(PolicyError::NotFound)
    );
    assert_eq!(
        host.store()
            .release_route(&b.public, &b.enrollment, &mine.id, NOW),
        Err(PolicyError::NotFound)
    );
    assert_eq!(
        host.store()
            .device_route_request(&b.public, &b.enrollment, &mine.id, NOW),
        Err(PolicyError::NotFound)
    );
    assert!(host.authorization(&mine.id, NOW).is_ok());
    let released = host
        .store()
        .release_route(&a.public, &a.enrollment, &mine.id, NOW)
        .unwrap();
    assert_eq!(released.status, RequestStatus::Released);
    assert_eq!(
        host.store()
            .release_route(&a.public, &a.enrollment, &mine.id, NOW),
        Err(PolicyError::AlreadyDecided)
    );
    assert_eq!(
        host.authorization(&mine.id, NOW),
        Err(PolicyError::AlreadyDecided)
    );
}

#[test]
fn audit_holds_no_destinations_and_device_events_are_bounded() {
    let mut host = Host::new("audit");
    let device = host.active_device(1);
    host.grant(
        &device,
        &http_grant("secret-app.example.com", Consent::Confirm),
    )
    .unwrap();
    let route = RouteSpec {
        destination: Destination::Https {
            address: addr("127.0.0.1:8443"),
            server_name: ServerName::parse("hidden.internal").unwrap(),
            trust_root: TrustRoot([0x77; 32]),
        },
        ..http_route(Some("secret-app.example.com"), 1)
    };
    let request = host.request(&device, 1, route, NOW).unwrap();
    host.confirm(&device, &request, NOW).unwrap();
    let reader = host.reader();
    let events: Vec<_> = host
        .store()
        .policy_audit(reader.owner())
        .unwrap()
        .into_iter()
        .map(|r| (r.event, r.actor))
        .collect();
    let expected = [
        ("enrollment-approved", "owner-key"),
        ("grant-created", "owner-key"),
        ("route-requested", "device"),
        ("route-confirmed", "owner-key"),
    ];
    assert_eq!(
        events,
        expected
            .iter()
            .map(|(e, a)| (e.to_string(), a.to_string()))
            .collect::<Vec<_>>()
    );

    host.state = None;
    let conn = raw(&host.database());
    let mut statement = conn
        .prepare("SELECT event, actor, enrollment, subject FROM policy_audit")
        .unwrap();
    let mut bytes = Vec::new();
    for row in statement
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Option<Vec<u8>>>(3)?,
            ))
        })
        .unwrap()
    {
        let (event, actor, enrollment, subject) = row.unwrap();
        bytes.extend(event.into_bytes());
        bytes.extend(actor.into_bytes());
        bytes.extend(enrollment);
        bytes.extend(subject.unwrap_or_default());
    }
    drop(statement);
    for secret in [
        &b"secret-app"[..],
        b"hidden.internal",
        &[0x77; 32],
        &[127, 0, 0, 1],
    ] {
        assert!(
            !bytes.windows(secret.len()).any(|w| w == secret),
            "audit leaked {secret:?}"
        );
    }

    // Device events are capped by count; owner history survives a device flood.
    conn.execute_batch("BEGIN").unwrap();
    for _ in 0..MAX_DEVICE_AUDIT {
        conn.execute(
            "INSERT INTO policy_audit (at, event, actor, enrollment, revision)
             VALUES (?1, 'route-requested', 'device', ?2, 0)",
            rusqlite::params![NOW as i64, device.enrollment.as_bytes().as_slice()],
        )
        .unwrap();
    }
    conn.execute_batch("COMMIT").unwrap();
    drop(conn);
    host.restart();
    host.store()
        .release_route(&device.public, &device.enrollment, &request.id, NOW + 1)
        .unwrap();
    let reader = host.reader();
    let records = host.store().policy_audit(reader.owner()).unwrap();
    assert_eq!(
        records.iter().filter(|r| r.actor == "device").count() as i64,
        MAX_DEVICE_AUDIT
    );
    assert_eq!(records.iter().filter(|r| r.actor == "owner-key").count(), 3);
    assert_eq!(records.last().unwrap().event, "route-released");

    // Every record expires after the retention period.
    let later = NOW + AUDIT_RETENTION + 2;
    // Retention runs from the durable clock, which the owner must first move past
    // the jump bound.
    let reader = host.reader();
    host.store()
        .advance_policy_clock(reader.owner(), later)
        .unwrap();
    let other = host.enroll(3, later);
    let command = host.command(
        OwnerAction::ApproveEnrollment,
        ObjectDigest::enrollment(&other.view),
        0,
        later,
    );
    host.store()
        .approve_device(command, &other.enrollment, later)
        .unwrap();
    let reader = host.reader();
    let records = host.store().policy_audit(reader.owner()).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].enrollment, other.enrollment);
}

fn count(path: &Path, sql: &str) -> i64 {
    raw(path).query_row(sql, [], |r| r.get(0)).unwrap()
}

fn wide_op(n: u32) -> OperationId {
    let mut bytes = [0xee; 16];
    bytes[..4].copy_from_slice(&n.to_be_bytes());
    OperationId::from_bytes(bytes)
}

fn drain(host: &mut Host) {
    for item in host.store().policy_work().unwrap() {
        host.store().complete_policy_work(item.seq).unwrap();
    }
}

#[test]
fn ended_requests_and_cleanup_work_stay_bounded() {
    let mut host = Host::new("bounded");
    let device = host.active_device(1);
    let other = host.active_device(2);
    host.grant(&device, &tcp_grant(2000, 2000, Consent::Automatic))
        .unwrap();
    host.grant(&other, &tcp_grant(2100, 2100, Consent::Automatic))
        .unwrap();
    let cycle = |host: &mut Host, n: u32| -> Result<(), PolicyError> {
        let store = &mut host.state.as_mut().unwrap().store;
        let view = store.request_route(
            &device.public,
            &device.enrollment,
            &wide_op(n),
            tcp_route(Some(2000), 22),
            &reserved(),
            NOW,
            &mut host.ids,
        )?;
        store.release_route(&device.public, &device.enrollment, &view.id, NOW)?;
        Ok(())
    };
    // Pending cleanup work pushes back on the device that causes it.
    for n in 0..MAX_PENDING_CLEANUP as u32 {
        cycle(&mut host, n).unwrap();
    }
    assert_eq!(cycle(&mut host, 1_000), Err(PolicyError::QuotaExceeded));
    assert_eq!(
        host.store().policy_work().unwrap().len() as i64,
        MAX_PENDING_CLEANUP
    );
    // Another enrollment is unaffected.
    host.request(&other, 1, tcp_route(Some(2100), 22), NOW)
        .unwrap();
    // Drained, the device continues, and ended rows stay bounded.
    for n in MAX_PENDING_CLEANUP as u32..400 {
        drain(&mut host);
        cycle(&mut host, n).unwrap();
    }
    drain(&mut host);
    host.state = None;
    let ended = count(
        &host.database(),
        "SELECT count(*) FROM route_requests WHERE status = 'released'",
    );
    assert!(ended <= MAX_RETAINED_REQUESTS + 1, "{ended} ended rows");
    assert_eq!(
        count(&host.database(), "SELECT count(*) FROM policy_work"),
        0
    );
}

#[test]
fn a_wrong_clock_cannot_end_policy_or_purge_history() {
    let mut host = Host::new("clock");
    let device = host.active_device(1);
    host.grant(&device, &tcp_grant(2000, 2000, Consent::Automatic))
        .unwrap();
    let route = host
        .request(&device, 1, tcp_route(Some(2000), 22), NOW)
        .unwrap();
    let reader = host.reader();
    let history = host.store().policy_audit(reader.owner()).unwrap();
    assert_eq!(history.len(), 3);

    // One wildly wrong reading is refused by every write, with a typed error.
    let wrong = NOW + 10 * 365 * DAY;
    assert_eq!(
        host.store().sweep_policy(wrong),
        Err(PolicyError::ClockJump)
    );
    assert_eq!(
        host.request(&device, 2, tcp_route(None, 23), wrong),
        Err(PolicyError::ClockJump)
    );
    let late = host.enroll(9, wrong);
    let command = host.command(
        OwnerAction::ApproveEnrollment,
        ObjectDigest::enrollment(&late.view),
        0,
        wrong,
    );
    assert_eq!(
        host.store()
            .approve_device(command, &late.enrollment, wrong),
        Err(PolicyError::ClockJump)
    );
    // Once the clock is corrected nothing was ended or purged.
    assert_eq!(
        host.authorization(&route.id, NOW + 1).map(|a| *a.request()),
        Ok(route.id)
    );
    assert_eq!(host.store().policy_audit(reader.owner()).unwrap(), history);

    // The bound is inclusive.
    assert_eq!(
        host.store().sweep_policy(NOW + MAX_CLOCK_JUMP + 1),
        Err(PolicyError::ClockJump)
    );
    host.store().sweep_policy(NOW + MAX_CLOCK_JUMP).unwrap();
    assert_eq!(
        host.authorization(&route.id, NOW + MAX_CLOCK_JUMP),
        Err(PolicyError::Expired)
    );
    drain(&mut host);

    // A larger real step needs the owner, and the transaction that first sees it
    // never purges: retention runs from the previous high-water mark.
    host.store()
        .advance_policy_clock(reader.owner(), NOW + AUDIT_RETENTION - 10)
        .unwrap();
    host.store()
        .sweep_policy(NOW + AUDIT_RETENTION + 10)
        .unwrap();
    assert_eq!(host.store().policy_audit(reader.owner()).unwrap(), history);
    host.store()
        .sweep_policy(NOW + AUDIT_RETENTION + 10)
        .unwrap();
    assert_eq!(host.store().policy_audit(reader.owner()).unwrap(), []);
    host.state = None;
    // The durable mark never moves back.
    rejected(
        raw(&host.database()).execute("UPDATE policy_clock SET high_water = 0", []),
        "policy clock never moves back",
    );
}

#[test]
fn a_long_route_must_be_confirmed_within_the_confirmation_window() {
    let mut host = Host::new("window");
    let device = host.active_device(1);
    host.grant(&device, &tcp_grant(2000, 2001, Consent::Confirm))
        .unwrap();
    let long = |public| RouteSpec {
        lifetime: 3600,
        ..tcp_route(Some(public), 22)
    };
    let late = host.request(&device, 1, long(2000), NOW).unwrap();
    let timely = host.request(&device, 2, long(2001), NOW).unwrap();
    const { assert!(3600 > CONFIRMATION_WINDOW) };
    assert_eq!(late.confirm_by, Some(NOW + CONFIRMATION_WINDOW));
    assert_eq!(late.expires_at, NOW + 3600);
    assert_eq!(
        host.confirm(&device, &late, NOW + CONFIRMATION_WINDOW),
        Err(PolicyError::Expired)
    );
    let decision = host
        .confirm(&device, &timely, NOW + CONFIRMATION_WINDOW - 1)
        .unwrap();
    // Confirmation does not shorten the route itself.
    assert_eq!(decision.expires_at(), NOW + 3600);
}

#[test]
fn the_periodic_sweep_queues_cleanup_without_any_other_write() {
    let mut host = Host::new("sweep");
    let device = host.active_device(1);
    host.grant(&device, &tcp_grant(2000, 2000, Consent::Automatic))
        .unwrap();
    let route = host
        .request(
            &device,
            1,
            RouteSpec {
                lifetime: 60,
                ..tcp_route(Some(2000), 22)
            },
            NOW,
        )
        .unwrap();
    assert!(host.store().policy_work().unwrap().is_empty());
    host.store().sweep_policy(NOW + 59).unwrap();
    assert!(host.store().policy_work().unwrap().is_empty());
    host.store().sweep_policy(NOW + 60).unwrap();
    let work = host.store().policy_work().unwrap();
    assert_eq!(
        work.iter().map(|w| (w.kind, w.request)).collect::<Vec<_>>(),
        [(WorkKind::Cleanup, Some(route.id))]
    );
}

#[test]
fn ended_requests_are_purged_after_retention() {
    let mut host = Host::new("purge");
    let device = host.active_device(1);
    host.grant(
        &device,
        &GrantSpec {
            expires_at: NOW + 200 * DAY,
            ..tcp_grant(2000, 2000, Consent::Automatic)
        },
    )
    .unwrap();
    let first = host
        .request(&device, 1, tcp_route(Some(2000), 22), NOW)
        .unwrap();
    host.store()
        .release_route(&device.public, &device.enrollment, &first.id, NOW)
        .unwrap();
    drain(&mut host);
    // Within retention the operation is remembered.
    assert_eq!(
        host.request(&device, 1, tcp_route(Some(2000), 23), NOW + 10),
        Err(PolicyError::Conflict)
    );
    let reader = host.reader();
    let later = NOW + 600 + AUDIT_RETENTION + 10;
    host.store()
        .advance_policy_clock(reader.owner(), later)
        .unwrap();
    host.store().sweep_policy(later).unwrap();
    host.state = None;
    assert_eq!(
        count(&host.database(), "SELECT count(*) FROM route_requests"),
        0
    );
    host.restart();
    // After the purge the operation ID makes a new request.
    let again = host
        .request(&device, 1, tcp_route(Some(2000), 23), later)
        .unwrap();
    assert_ne!(again.id, first.id);
}

#[test]
fn a_tampered_stored_request_is_refused_on_read() {
    let mut host = Host::new("tamper");
    let device = host.active_device(1);
    host.grant(&device, &tcp_grant(2000, 2000, Consent::Automatic))
        .unwrap();
    let route = host
        .request(&device, 1, tcp_route(Some(2000), 22), NOW)
        .unwrap();
    host.state = None;
    let conn = raw(&host.database());
    conn.execute_batch("DROP TRIGGER route_requests_immutable")
        .unwrap();
    conn.execute(
        "UPDATE route_requests SET port = 23 WHERE id = ?1",
        [route.id.as_bytes().as_slice()],
    )
    .unwrap();
    drop(conn);
    host.restart();
    assert!(matches!(
        host.authorization(&route.id, NOW + 1),
        Err(PolicyError::Store(_))
    ));
    assert!(matches!(
        host.store()
            .device_route_request(&device.public, &device.enrollment, &route.id, NOW + 1),
        Err(PolicyError::Store(_))
    ));
}

#[test]
fn session_issuance_checks_the_enrollment_inside_its_transaction() {
    let mut host = Host::new("session");
    let device = host.active_device(1);
    let pending = host.enroll(2, NOW);
    let check = |host: &mut Host, enrollment: &EnrollmentId, key: &PublicKey| {
        host.store()
            .transaction(|tx| check_enrollment_active(tx, enrollment, key))
    };
    assert_eq!(check(&mut host, &device.enrollment, &device.public), Ok(1));
    assert_eq!(
        check(&mut host, &device.enrollment, &pending.public),
        Err(PolicyError::NotFound)
    );
    assert_eq!(
        check(&mut host, &pending.enrollment, &pending.public),
        Err(PolicyError::NotActive)
    );
    host.revoke(&device, NOW + 1);
    assert_eq!(
        check(&mut host, &device.enrollment, &device.public),
        Err(PolicyError::Revoked)
    );

    // Revoking again is refused and leaves no audit record.
    let reader = host.reader();
    let history = host.store().policy_audit(reader.owner()).unwrap();
    let revision = host.revision(&device.enrollment);
    let command = host.command(
        OwnerAction::RevokeEnrollment,
        ObjectDigest::enrollment(&device.view),
        revision,
        NOW + 2,
    );
    assert_eq!(
        host.store()
            .revoke_device(command, &device.enrollment, NOW + 2),
        Err(PolicyError::Revoked)
    );
    assert_eq!(host.store().policy_audit(reader.owner()).unwrap(), history);
    assert_eq!(host.revision(&device.enrollment), revision);
}

#[test]
fn device_audit_is_capped_per_enrollment() {
    let mut host = Host::new("device-audit");
    let noisy = host.active_device(1);
    let quiet = host.active_device(2);
    host.grant(&noisy, &tcp_grant(2000, 2000, Consent::Automatic))
        .unwrap();
    host.grant(&quiet, &tcp_grant(2100, 2100, Consent::Automatic))
        .unwrap();
    host.request(&quiet, 1, tcp_route(Some(2100), 22), NOW)
        .unwrap();
    host.state = None;
    let conn = raw(&host.database());
    conn.execute_batch("BEGIN").unwrap();
    for _ in 0..MAX_DEVICE_AUDIT {
        conn.execute(
            "INSERT INTO policy_audit (at, event, actor, enrollment, revision)
             VALUES (?1, 'route-requested', 'device', ?2, 0)",
            rusqlite::params![NOW as i64, noisy.enrollment.as_bytes().as_slice()],
        )
        .unwrap();
    }
    conn.execute_batch("COMMIT").unwrap();
    drop(conn);
    host.restart();
    host.request(&noisy, 1, tcp_route(Some(2000), 22), NOW)
        .unwrap();
    let reader = host.reader();
    let records = host.store().policy_audit(reader.owner()).unwrap();
    let device_events = |enrollment: &EnrollmentId| {
        records
            .iter()
            .filter(|r| r.actor == "device" && r.enrollment == *enrollment)
            .count() as i64
    };
    assert_eq!(device_events(&noisy.enrollment), MAX_DEVICE_AUDIT);
    assert_eq!(device_events(&quiet.enrollment), 1);
}

#[test]
fn schema_enforces_limits_protocols_and_unique_open_bindings() {
    let mut host = Host::new("schema-limits");
    let device = host.active_device(1);
    let web = host
        .grant(&device, &http_grant("app.example.com", Consent::Automatic))
        .unwrap();
    host.grant(&device, &tcp_grant(2222, 2222, Consent::Automatic))
        .unwrap();
    let http = host
        .request(&device, 1, http_route(Some("app.example.com"), 3000), NOW)
        .unwrap();
    let tcp = host
        .request(&device, 2, tcp_route(Some(2222), 22), NOW)
        .unwrap();
    host.state = None;
    let conn = raw(&host.database());
    let copy = |id: &RequestId, grant: Option<&[u8]>, public_port: Option<i64>| {
        conn.execute(
            "INSERT INTO route_requests SELECT randomblob(16), randomblob(32), enrollment,
                 coalesce(?2, grant_id), randomblob(16), intent, policy_revision, protocol,
                 hostname, coalesce(?3, public_port), scheme, address, port, server_name,
                 trust_root, private_network, persistent, lifetime, status, created_at,
                 confirm_by, expires_at, 0 FROM route_requests WHERE id = ?1",
            rusqlite::params![id.as_bytes().as_slice(), grant, public_port],
        )
    };
    // One open request per hostname and per protocol and public port.
    rejected(
        copy(&http.id, None, None),
        "UNIQUE constraint failed: route_requests.hostname",
    );
    rejected(
        copy(&tcp.id, None, None),
        "UNIQUE constraint failed: route_requests.protocol, route_requests.public_port",
    );
    // A request's protocol always matches its grant's.
    rejected(
        copy(&tcp.id, Some(web.id.as_bytes().as_slice()), Some(2223)),
        "route requests require an active grant",
    );
    // Grants per enrollment are bounded below the code path too.
    conn.execute_batch("BEGIN").unwrap();
    let insert_grant = |n: u16| {
        conn.execute(
            "INSERT INTO grants (id, enrollment, revision, status, protocol, port_low,
                 port_high, consent, private_network, persistent, max_lifetime, quota,
                 created_at, expires_at)
             VALUES (randomblob(16), ?1, 1, 'active', 'tcp', ?2, ?2, 'automatic', 0, 0, 60,
                 1, 1, ?3)",
            rusqlite::params![
                device.enrollment.as_bytes().as_slice(),
                10_000 + i64::from(n),
                (NOW + DAY) as i64
            ],
        )
    };
    for n in 2..MAX_GRANTS as u16 {
        insert_grant(n).unwrap();
    }
    rejected(insert_grant(500), "grant limit reached");
    conn.execute_batch("COMMIT").unwrap();
    // Queued work is never rewritten.
    conn.execute(
        "INSERT INTO policy_work (kind, enrollment, request, revision)
         VALUES ('disconnect', ?1, NULL, 1)",
        [device.enrollment.as_bytes().as_slice()],
    )
    .unwrap();
    rejected(
        conn.execute("UPDATE policy_work SET revision = 2", []),
        "policy work is immutable",
    );
    // Cleanup is queued at most once per request.
    let cleanup = || {
        conn.execute(
            "INSERT INTO policy_work (kind, enrollment, request, revision)
             VALUES ('cleanup', ?1, ?2, 1)",
            [
                device.enrollment.as_bytes().as_slice(),
                tcp.id.as_bytes().as_slice(),
            ],
        )
    };
    cleanup().unwrap();
    rejected(cleanup(), "UNIQUE constraint failed: policy_work.request");
}

#[test]
fn temporary_lease_expiry_fences_route_and_quarantines_binding_until_cleanup() {
    let mut host = Host::new("route-quarantine");
    let device = host.active_device(37);
    host.grant(
        &device,
        &GrantSpec {
            expires_at: NOW + 200 * DAY,
            ..tcp_grant(2240, 2240, Consent::Automatic)
        },
    )
    .unwrap();
    let route = host
        .request(&device, 91, tcp_route(Some(2240), 22), NOW)
        .unwrap();
    let request_id = route.id;

    // Simulate A06 having reserved and activated this route after external checks.
    // Close the single-writer Store before the raw connection edits fixture state.
    host.state = None;
    raw(&host.database())
        .execute(
            "INSERT INTO route_reservations (request, protocol, public_port, persistent, state,
             session_generation, local_bound, ingress_verified, lease_expires_at)
         VALUES (?1, 'tcp', 2240, 0, 'ready', 1, 1, 1, ?2)",
            rusqlite::params![
                request_id.as_bytes().as_slice(),
                NOW as i64 + LEASE_SECONDS as i64
            ],
        )
        .unwrap();
    host.restart();

    host.store().sweep_policy(NOW + LEASE_SECONDS).unwrap();
    let reservation = host.store().route_reservations().unwrap().remove(0);
    assert_eq!(reservation.state, ReservationState::Offline);
    assert_eq!(
        host.store()
            .device_route_request(
                &device.public,
                &device.enrollment,
                &request_id,
                NOW + LEASE_SECONDS
            )
            .unwrap()
            .status,
        RequestStatus::Released
    );
    let cleanup = host
        .store()
        .policy_work()
        .unwrap()
        .into_iter()
        .find(|work| work.request == Some(request_id))
        .unwrap();

    // A generic work consumer cannot skip A06's resource verification/quarantine.
    host.store().complete_policy_work(cleanup.seq).unwrap();
    assert!(
        host.store()
            .policy_work()
            .unwrap()
            .iter()
            .any(|work| work.seq == cleanup.seq)
    );
    assert_eq!(
        host.store()
            .complete_route_cleanup(cleanup.seq, NOW + LEASE_SECONDS, false),
        Err(PolicyError::CleanupUnverified)
    );

    // A subsequently observed forward step cannot be lost by a stale cleanup callback.
    // Cleanup can finish after the retention window. Pruning must leave the
    // referenced request intact during quarantine or every policy write fails.
    let future = NOW + AUDIT_RETENTION + DAY;
    let owner = host.reader();
    host.store()
        .advance_policy_clock(owner.owner(), future)
        .unwrap();
    host.store()
        .complete_route_cleanup(cleanup.seq, NOW + LEASE_SECONDS, true)
        .unwrap();
    assert_eq!(
        host.store().route_reservations().unwrap()[0].quarantine_until,
        Some(future + QUARANTINE_SECONDS)
    );

    // Even though the old request ended, the exact port remains held during quarantine.
    assert_eq!(
        host.request(
            &device,
            92,
            tcp_route(Some(2240), 22),
            NOW + LEASE_SECONDS + 1
        ),
        Err(PolicyError::BindingInUse)
    );
    host.store()
        .sweep_policy(future + QUARANTINE_SECONDS - 1)
        .unwrap();
    assert_eq!(host.store().route_reservations().unwrap().len(), 1);
    host.store()
        .sweep_policy(future + QUARANTINE_SECONDS + 1)
        .unwrap();
    assert!(host.store().route_reservations().unwrap().is_empty());
    assert!(
        host.request(
            &device,
            93,
            tcp_route(Some(2240), 22),
            future + QUARANTINE_SECONDS + 1
        )
        .is_ok()
    );
}

fn approve_batch(
    host: &mut Host,
    device: &Device,
    signed: &[GrantSpec],
    applied: &[GrantSpec],
) -> Result<u64, PolicyError> {
    let subject = carrothole::policy::approval_digest(
        ObjectDigest::enrollment(&device.view),
        &device.enrollment,
        signed,
    );
    let command = host.command(OwnerAction::ApproveEnrollment, subject, 0, NOW);
    host.state
        .as_mut()
        .unwrap()
        .store
        .approve_device_with_grants(
            command,
            &device.enrollment,
            applied,
            &reserved(),
            NOW,
            &mut host.ids,
        )
}

#[test]
fn one_approval_binds_all_permissions_and_rolls_back_conflicts() {
    let mut host = Host::new("batch");
    let device = host.enroll(1, NOW);
    let grants = [
        http_grant("app.example.com", Consent::Automatic),
        tcp_grant(31001, 31001, Consent::Automatic),
        udp_grant(31002, 31002, Consent::Automatic),
    ];
    let mut changed = grants.clone();
    changed[1].persistent = true;
    assert_eq!(
        approve_batch(&mut host, &device, &grants, &changed),
        Err(PolicyError::WrongSubject)
    );
    assert_eq!(
        approve_batch(&mut host, &device, &[], &grants),
        Err(PolicyError::WrongSubject)
    );
    let mut conflict = grants.clone();
    conflict[2] = conflict[0].clone();
    assert_eq!(
        approve_batch(&mut host, &device, &conflict, &conflict),
        Err(PolicyError::Overlap)
    );
    assert_eq!(host.revision(&device.enrollment), 0);
    assert_eq!(approve_batch(&mut host, &device, &grants, &grants), Ok(4));
    assert_eq!(host.revision(&device.enrollment), 4);
    assert_eq!(
        approve_batch(&mut host, &device, &grants, &grants),
        Err(PolicyError::StaleRevision)
    );
    for (n, route) in [
        http_route(Some("app.example.com"), 3000),
        tcp_route(Some(31001), 21001),
        udp_route(Some(31002), 21002),
    ]
    .into_iter()
    .enumerate()
    {
        let request = host.request(&device, n as u8 + 1, route, NOW).unwrap();
        assert_eq!(request.status, RequestStatus::Approved);
        host.authorization(&request.id, NOW).unwrap();
    }
    assert_eq!(
        host.request(&device, 5, udp_route(Some(31001), 21001), NOW),
        Err(PolicyError::NoGrant)
    );
}

#[test]
fn initial_permissions_reject_private_origins_ranges_and_reserved_names() {
    let mut host = Host::new("batch-invalid");
    let device = host.enroll(1, NOW);
    let mut private = tcp_grant(31001, 31001, Consent::Automatic);
    private.private_network = true;
    for (spec, error) in [
        (private, PolicyError::PrivateNetworkNotGranted),
        (
            tcp_grant(31001, 31003, Consent::Automatic),
            PolicyError::InvalidPorts,
        ),
        (
            http_grant("carrothole.example.com", Consent::Automatic),
            PolicyError::Reserved,
        ),
        (
            udp_grant(443, 443, Consent::Automatic),
            PolicyError::Reserved,
        ),
    ] {
        let grants = [spec];
        assert_eq!(
            approve_batch(&mut host, &device, &grants, &grants),
            Err(error)
        );
        assert_eq!(host.revision(&device.enrollment), 0);
    }
}

fn extend_batch(
    host: &mut Host,
    device: &Device,
    subject: ObjectDigest,
    revision: u64,
    grants: &[GrantSpec],
) -> Result<u64, PolicyError> {
    let command = host.command(OwnerAction::ApproveEnrollment, subject, revision, NOW);
    host.state.as_mut().unwrap().store.extend_device_access(
        command,
        &device.enrollment,
        grants,
        &reserved(),
        NOW,
        &mut host.ids,
    )
}

#[test]
fn one_extension_binds_the_ordered_batch_and_rolls_back_conflicts() {
    use carrothole::policy::{access_extension_digest, approval_digest};

    let mut host = Host::new("extend");
    let device = host.enroll(1, NOW);
    let identity = ObjectDigest::enrollment(&device.view);
    let requested = [
        tcp_grant(31001, 31001, Consent::Automatic),
        udp_grant(31002, 31002, Consent::Automatic),
    ];
    let subject = access_extension_digest(identity, &device.enrollment, &requested);
    let pending = approval_digest(identity, &device.enrollment, &requested);
    assert_eq!(
        extend_batch(&mut host, &device, subject, 0, &requested),
        Err(PolicyError::NotActive)
    );
    let command = host.command(OwnerAction::ApproveEnrollment, subject, 0, NOW);
    let store = &mut host.state.as_mut().unwrap().store;
    assert_eq!(
        store.approve_device_with_grants(
            command,
            &device.enrollment,
            &requested,
            &reserved(),
            NOW,
            &mut host.ids,
        ),
        Err(PolicyError::WrongSubject)
    );
    host.approve(&device);
    let existing_spec = http_grant("app.example.com", Consent::Automatic);
    let existing = host.grant(&device, &existing_spec).unwrap();
    let route = host
        .request(&device, 1, http_route(Some("app.example.com"), 3000), NOW)
        .unwrap();
    let mut reordered = requested.clone();
    reordered.reverse();
    let mut broadened = requested.clone();
    broadened[1].persistent = !broadened[1].persistent;
    for (proof, batch) in [
        (pending, &requested),
        (subject, &reordered),
        (subject, &broadened),
    ] {
        assert_eq!(
            extend_batch(&mut host, &device, proof, 2, batch),
            Err(PolicyError::WrongSubject)
        );
    }

    let conflict = [requested[0].clone(), existing_spec];
    let conflict_subject = access_extension_digest(identity, &device.enrollment, &conflict);
    assert_eq!(
        extend_batch(&mut host, &device, conflict_subject, 2, &conflict),
        Err(PolicyError::Overlap)
    );
    let reader = host.reader();
    let after_conflict = host
        .store()
        .grants(reader.owner(), &device.enrollment, NOW)
        .unwrap();
    assert_eq!(after_conflict.len(), 1);
    assert_eq!(after_conflict[0].id, existing.id);
    assert_eq!(host.revision(&device.enrollment), 2);

    assert_eq!(
        extend_batch(&mut host, &device, subject, 2, &requested),
        Ok(4)
    );
    assert_eq!(
        extend_batch(&mut host, &device, subject, 2, &requested),
        Err(PolicyError::StaleRevision)
    );
    host.restart();
    assert_eq!(host.revision(&device.enrollment), 4);
    let reader = host.reader();
    let grants = host
        .store()
        .grants(reader.owner(), &device.enrollment, NOW)
        .unwrap();
    assert_eq!(grants.len(), 3);
    assert!(grants.iter().any(|grant| grant.id == existing.id));
    host.authorization(&route.id, NOW).unwrap();
    assert_eq!(
        host.request(&device, 2, udp_route(Some(31001), 21001), NOW),
        Err(PolicyError::NoGrant)
    );
    for (n, route) in [tcp_route(Some(31001), 21001), udp_route(Some(31002), 21002)]
        .into_iter()
        .enumerate()
    {
        let request = host.request(&device, n as u8 + 3, route, NOW).unwrap();
        assert_eq!(request.status, RequestStatus::Approved);
    }
    let revoke = host.command(OwnerAction::RevokeEnrollment, identity, 4, NOW);
    assert_eq!(
        host.store().revoke_device(revoke, &device.enrollment, NOW),
        Ok(5)
    );
    assert_eq!(
        extend_batch(&mut host, &device, subject, 5, &requested),
        Err(PolicyError::Revoked)
    );
}

#[test]
fn access_extension_rejects_empty_private_ranged_and_expired_permissions() {
    use carrothole::policy::access_extension_digest;

    let mut host = Host::new("extend-invalid");
    let device = host.active_device(1);
    let identity = ObjectDigest::enrollment(&device.view);
    let mut private = tcp_grant(31001, 31001, Consent::Automatic);
    private.private_network = true;
    let mut expired = http_grant("app.example.com", Consent::Automatic);
    expired.expires_at = NOW;
    for (grants, error) in [
        (vec![], PolicyError::GrantLimit),
        (vec![private], PolicyError::PrivateNetworkNotGranted),
        (
            vec![tcp_grant(31001, 31003, Consent::Automatic)],
            PolicyError::InvalidPorts,
        ),
        (vec![expired], PolicyError::InvalidLifetime),
    ] {
        assert_eq!(
            extend_batch(
                &mut host,
                &device,
                access_extension_digest(identity, &device.enrollment, &grants),
                1,
                &grants,
            ),
            Err(error)
        );
    }
    assert_eq!(host.revision(&device.enrollment), 1);
}

fn trusted_terms() -> TrustedHttpSpec {
    TrustedHttpSpec {
        zone: name("dev.example.com"),
        max_lifetime: 1_200,
        quota: 2,
        expires_at: NOW + 900,
    }
}

fn trusted_zone() -> Reserved {
    reserved()
        .reserve_name(name("held.dev.example.com"))
        .with_trusted_http_zone(trusted_terms().zone)
}

fn trusted_subject(
    device: &Device,
    grants: &[GrantSpec],
    terms: &TrustedHttpSpec,
    extend: bool,
) -> ObjectDigest {
    let identity = ObjectDigest::enrollment(&device.view);
    let base = if extend {
        access_extension_digest(identity, &device.enrollment, grants)
    } else {
        approval_digest(identity, &device.enrollment, grants)
    };
    trusted_http_approval_digest(base, &device.enrollment, terms, extend)
}

fn approve_trusted(
    host: &mut Host,
    device: &Device,
    proof: VerifiedOwnerCommand,
    grants: &[GrantSpec],
    terms: &TrustedHttpSpec,
    extend: bool,
    policy: &Reserved,
) -> Result<u64, PolicyError> {
    host.state.as_mut().unwrap().store.approve_trusted_http(
        proof,
        &device.enrollment,
        grants,
        terms,
        extend,
        policy,
        NOW,
        &mut host.ids,
    )
}

fn trusted_request(
    host: &mut Host,
    device: &Device,
    operation: u8,
    spec: RouteSpec,
    now: u64,
) -> Result<RouteRequestView, PolicyError> {
    host.state.as_mut().unwrap().store.request_route(
        &device.public,
        &device.enrollment,
        &op(operation),
        spec,
        &trusted_zone(),
        now,
        &mut host.ids,
    )
}

#[test]
fn trusted_http_needs_a_fresh_passkey_over_the_exact_terms_and_transition() {
    let mut host = Host::new("trusted-http-proof");
    let mut passkey = Passkey::new(1);
    let session = host.passkey_session(&mut passkey);
    let device = host.enroll(24, NOW);
    let exact = [http_grant("configured.dev.example.com", Consent::Confirm)];
    let terms = trusted_terms();
    let pending = trusted_subject(&device, &exact, &terms, false);
    let extension = trusted_subject(&device, &exact, &terms, true);

    let proof = host.command(OwnerAction::ApproveEnrollment, pending, 0, NOW);
    assert_eq!(
        approve_trusted(
            &mut host,
            &device,
            proof,
            &exact,
            &terms,
            false,
            &trusted_zone()
        ),
        Err(PolicyError::WrongAction)
    );
    let old = approval_digest(
        ObjectDigest::enrollment(&device.view),
        &device.enrollment,
        &exact,
    );
    for subject in [old, extension] {
        let proof = host.passkey_command(
            &session,
            &mut passkey,
            OwnerAction::ApproveEnrollment,
            subject,
            0,
        );
        assert_eq!(
            approve_trusted(
                &mut host,
                &device,
                proof,
                &exact,
                &terms,
                false,
                &trusted_zone()
            ),
            Err(PolicyError::WrongSubject)
        );
    }

    for altered in [
        TrustedHttpSpec {
            quota: 3,
            ..terms.clone()
        },
        TrustedHttpSpec {
            max_lifetime: 900,
            ..terms.clone()
        },
        TrustedHttpSpec {
            expires_at: NOW + 600,
            ..terms.clone()
        },
    ] {
        let proof = host.passkey_command(
            &session,
            &mut passkey,
            OwnerAction::ApproveEnrollment,
            pending,
            0,
        );
        assert_eq!(
            approve_trusted(
                &mut host,
                &device,
                proof,
                &exact,
                &altered,
                false,
                &trusted_zone()
            ),
            Err(PolicyError::WrongSubject)
        );
    }
    let proof = host.passkey_command(
        &session,
        &mut passkey,
        OwnerAction::ApproveEnrollment,
        pending,
        0,
    );
    assert_eq!(
        approve_trusted(
            &mut host,
            &device,
            proof,
            &exact,
            &terms,
            false,
            &reserved()
        ),
        Err(PolicyError::OutsideZone)
    );
    let proof = host.passkey_command(
        &session,
        &mut passkey,
        OwnerAction::ApproveEnrollment,
        pending,
        0,
    );
    assert_eq!(
        approve_trusted(
            &mut host,
            &device,
            proof,
            &exact,
            &terms,
            false,
            &trusted_zone()
        ),
        Ok(3)
    );
    assert_eq!(
        trusted_request(
            &mut host,
            &device,
            1,
            http_route(Some("configured.dev.example.com"), 3000),
            NOW
        )
        .unwrap()
        .status,
        RequestStatus::Awaiting
    );
    assert_eq!(
        trusted_request(
            &mut host,
            &device,
            2,
            http_route(Some("new.dev.example.com"), 3000),
            NOW
        )
        .unwrap()
        .status,
        RequestStatus::Approved
    );

    let other = host.active_device(25);
    let new_route = http_route(Some("other.dev.example.com"), 3000);
    assert_eq!(
        trusted_request(&mut host, &other, 2, new_route.clone(), NOW),
        Err(PolicyError::NoGrant)
    );
    let trusted_only = trusted_subject(&other, &[], &terms, true);
    for (revision, expected) in [
        (0, Err(PolicyError::StaleRevision)),
        (1, Ok(2)),
        (2, Err(PolicyError::Overlap)),
    ] {
        let proof = host.passkey_command(
            &session,
            &mut passkey,
            OwnerAction::ApproveEnrollment,
            trusted_only,
            revision,
        );
        assert_eq!(
            approve_trusted(&mut host, &other, proof, &[], &terms, true, &trusted_zone()),
            expected
        );
    }
    assert!(trusted_request(&mut host, &other, 2, new_route, NOW).is_ok());
}

#[test]
fn trusted_http_requests_are_exact_temporary_loopback_and_respect_ownership() {
    let mut host = Host::new("trusted-http-requests");
    let mut passkey = Passkey::new(1);
    let session = host.passkey_session(&mut passkey);
    let device = host.active_device(31);
    let other = host.active_device(32);
    let terms = trusted_terms();
    for device in [&device, &other] {
        let subject = trusted_subject(device, &[], &terms, true);
        let proof = host.passkey_command(
            &session,
            &mut passkey,
            OwnerAction::ApproveEnrollment,
            subject,
            1,
        );
        assert_eq!(
            approve_trusted(&mut host, device, proof, &[], &terms, true, &trusted_zone()),
            Ok(2)
        );
    }
    host.grant(
        &other,
        &http_grant("foreign.dev.example.com", Consent::Confirm),
    )
    .unwrap();
    let protected = [
        "carrothole.dev.example.com",
        "quic.dev.example.com",
        "www.dev.example.com",
        "mail.dev.example.com",
        "held.dev.example.com",
    ];
    for hostname in protected {
        assert_eq!(
            trusted_request(&mut host, &device, 1, http_route(Some(hostname), 3000), NOW),
            Err(PolicyError::Reserved),
        );
    }
    for hostname in [
        "nested.another.dev.example.com",
        "outside.example.com",
        "unrelated.invalid",
    ] {
        assert_eq!(
            trusted_request(&mut host, &device, 1, http_route(Some(hostname), 3000), NOW),
            Err(PolicyError::OutsideZone),
        );
    }
    for spec in [
        http_route(None, 3000),
        http_route(Some("foreign.dev.example.com"), 3000),
        tcp_route(Some(2222), 3000),
        udp_route(Some(2222), 3000),
    ] {
        assert_eq!(
            trusted_request(&mut host, &device, 1, spec, NOW),
            Err(PolicyError::NoGrant)
        );
    }

    let route = http_route(Some("api.dev.example.com"), 3000);
    for (spec, error) in [
        (
            RouteSpec {
                persistent: true,
                ..route.clone()
            },
            PolicyError::PersistentNotGranted,
        ),
        (
            RouteSpec {
                private_network: true,
                destination: Destination::Http(addr("10.0.0.2:3000")),
                ..route.clone()
            },
            PolicyError::PrivateNetworkNotGranted,
        ),
        (
            RouteSpec {
                lifetime: 1_201,
                ..route.clone()
            },
            PolicyError::InvalidLifetime,
        ),
    ] {
        assert_eq!(
            trusted_request(&mut host, &device, 1, spec, NOW),
            Err(error)
        );
    }
    assert_eq!(
        host.request(&device, 1, route.clone(), NOW),
        Err(PolicyError::OutsideZone)
    );
    let request = trusted_request(&mut host, &device, 1, route.clone(), NOW).unwrap();
    assert_eq!(
        request.public,
        PublicBinding::Http(name("api.dev.example.com"))
    );
    assert_eq!(request.status, RequestStatus::Approved);
    assert_eq!(
        trusted_request(&mut host, &device, 1, route.clone(), NOW),
        Ok(request)
    );
    assert_eq!(
        trusted_request(&mut host, &other, 1, route, NOW),
        Err(PolicyError::BindingInUse)
    );
    assert!(matches!(
        host.grant(
            &other,
            &http_grant("api.dev.example.com", Consent::Automatic)
        ),
        Err(PolicyError::Overlap)
    ));
}

#[test]
fn trusted_http_quota_expiry_and_revocation_are_durable() {
    let mut host = Host::new("trusted-http-lifecycle");
    let mut passkey = Passkey::new(1);
    let session = host.passkey_session(&mut passkey);
    let device = host.active_device(39);
    let terms = trusted_terms();
    let subject = trusted_subject(&device, &[], &terms, true);
    let proof = host.passkey_command(
        &session,
        &mut passkey,
        OwnerAction::ApproveEnrollment,
        subject,
        1,
    );
    assert_eq!(
        approve_trusted(
            &mut host,
            &device,
            proof,
            &[],
            &terms,
            true,
            &trusted_zone()
        ),
        Ok(2)
    );
    let policy = trusted_zone();
    let start = std::sync::Barrier::new(3);
    let store = Mutex::new(host.store());
    let requests: Vec<_> = std::thread::scope(|scope| {
        let store = &store;
        let device = &device;
        let policy = &policy;
        let barrier = &start;
        let children: Vec<_> = (0..3u8)
            .map(|n| {
                scope.spawn(move || {
                    let route = http_route(Some(&format!("app{n}.dev.example.com")), 3000);
                    barrier.wait();
                    store.lock().unwrap().request_route(
                        &device.public,
                        &device.enrollment,
                        &op(n),
                        route,
                        policy,
                        NOW,
                        &mut Seeded(u32::from(n) * 1000),
                    )
                })
            })
            .collect();
        children
            .into_iter()
            .map(|child| child.join().unwrap())
            .collect()
    });
    assert_eq!(
        requests
            .iter()
            .filter(|r| **r == Err(PolicyError::QuotaExceeded))
            .count(),
        1,
    );
    let requests = requests
        .iter()
        .filter_map(|r| r.as_ref().ok())
        .collect::<Vec<_>>();
    assert_eq!(requests.len(), 2);

    host.restart();
    let existing = requests[0];
    assert!(host.authorization(&existing.id, NOW + 1).is_ok());
    let last = trusted_request(
        &mut host,
        &device,
        9,
        http_route(Some("last.dev.example.com"), 3000),
        NOW + 400,
    );
    assert_eq!(last, Err(PolicyError::QuotaExceeded));
    assert_eq!(
        host.authorization(&existing.id, NOW + 600),
        Err(PolicyError::Expired)
    );
    let last = trusted_request(
        &mut host,
        &device,
        9,
        http_route(Some("last.dev.example.com"), 3000),
        NOW + 600,
    )
    .unwrap();
    assert_eq!(last.expires_at, terms.expires_at);
    assert_eq!(
        host.authorization(&last.id, terms.expires_at),
        Err(PolicyError::Expired)
    );

    let reader = host.reader();
    let granted = host
        .store()
        .grants(reader.owner(), &device.enrollment, NOW + 601)
        .unwrap()
        .into_iter()
        .find(|view| view.id == last.grant)
        .unwrap();
    assert_eq!(granted.spec.scope, GrantScope::HttpDynamic(terms.zone));
    host.revoke_grant(
        &device,
        &GrantViewLite {
            id: granted.id,
            digest: granted.digest,
        },
        NOW + 601,
    );
    assert_eq!(
        host.authorization(&last.id, NOW + 601),
        Err(PolicyError::Revoked)
    );
    assert!(
        host.store()
            .policy_work()
            .unwrap()
            .iter()
            .any(|work| work.kind == WorkKind::Cleanup && work.request == Some(last.id))
    );
    assert_eq!(
        trusted_request(
            &mut host,
            &device,
            10,
            http_route(Some("other.dev.example.com"), 3000),
            NOW + 602
        ),
        Err(PolicyError::NoGrant)
    );
}

#[test]
fn trusted_http_approval_digest_matches_the_dashboard_vectors() {
    let enrollment = EnrollmentId::parse("enr_00112233445566778899aabbccddeeff").unwrap();
    let identity = ObjectDigest([
        0x2b, 0xcc, 0x09, 0x4a, 0xf9, 0x8d, 0x54, 0x1a, 0x5e, 0xdd, 0x02, 0xed, 0x9b, 0x8c, 0x2f,
        0x97, 0x31, 0x04, 0x0f, 0x8b, 0x25, 0x39, 0x40, 0x60, 0x23, 0xcd, 0x4b, 0x30, 0x6e, 0xf4,
        0x58, 0xcb,
    ]);
    let terms = TrustedHttpSpec {
        zone: name("dev.example.com"),
        max_lifetime: 3600,
        quota: 1,
        expires_at: 1_800_000_000,
    };
    let pending = trusted_http_approval_digest(identity, &enrollment, &terms, false);
    let base = access_extension_digest(identity, &enrollment, &[]);
    let active = trusted_http_approval_digest(base, &enrollment, &terms, true);
    let hex = |digest: ObjectDigest| {
        digest
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    assert_eq!(
        hex(pending),
        "687a0f9fd704d83f4bfdf413e0f29091aee04db344895d902a2582770261d25c"
    );
    assert_eq!(
        hex(active),
        "16fad18c605cf892230d6fe86e67f6e0f5b6dd42696f679ff68579cba5727692"
    );
}

#[test]
fn schema_v8_blocks_unauthorized_reservation_transfers() {
    let mut host = Host::new("schema-v8-transfer");
    let device = host.active_device(41);
    host.grant(
        &device,
        &GrantSpec {
            scope: GrantScope::Http(name("swap.example.com")),
            consent: Consent::Automatic,
            private_network: false,
            persistent: true,
            max_lifetime: 3600,
            quota: 2,
            expires_at: NOW + DAY,
        },
    )
    .unwrap();
    host.grant(
        &device,
        &GrantSpec {
            scope: GrantScope::Tcp(PortRange::new(2245, 2245).unwrap()),
            consent: Consent::Automatic,
            private_network: false,
            persistent: true,
            max_lifetime: 3600,
            quota: 2,
            expires_at: NOW + DAY,
        },
    )
    .unwrap();
    let http_first = host
        .request(
            &device,
            101,
            RouteSpec {
                public: PublicRequest::Http(Some(name("swap.example.com"))),
                destination: Destination::Http(addr("127.0.0.1:4000")),
                private_network: false,
                persistent: true,
                lifetime: 3600,
            },
            NOW,
        )
        .unwrap();
    let tcp_first = host
        .request(
            &device,
            102,
            RouteSpec {
                public: PublicRequest::Tcp(Some(port(2245))),
                destination: Destination::Tcp(addr("127.0.0.1:4001")),
                private_network: false,
                persistent: true,
                lifetime: 3600,
            },
            NOW,
        )
        .unwrap();
    host.state = None;
    let conn = raw(&host.database());
    conn.execute(
        "INSERT INTO route_reservations (request, protocol, hostname, persistent, state,
             session_generation, local_bound, ingress_verified)
         VALUES (?1, 'http', 'swap.example.com', 1, 'ready', 1, 1, 1)",
        [http_first.id.as_bytes().as_slice()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO route_reservations (request, protocol, public_port, persistent, state,
             session_generation, local_bound, ingress_verified)
         VALUES (?1, 'tcp', 2245, 1, 'ready', 1, 1, 1)",
        [tcp_first.id.as_bytes().as_slice()],
    )
    .unwrap();
    // Direct binding mutation remains forbidden.
    rejected(
        conn.execute(
            "UPDATE route_reservations SET hostname = 'other.example.com' WHERE request = ?1",
            [http_first.id.as_bytes().as_slice()],
        ),
        "route reservation binding is immutable",
    );
    // Transferring TCP or an unreleased HTTP reservation or changing generation is rejected.
    rejected(
        conn.execute(
            "UPDATE route_reservations SET request = ?1 WHERE request = ?2",
            [
                tcp_first.id.as_bytes().as_slice(),
                http_first.id.as_bytes().as_slice(),
            ],
        ),
        "route reservation transfer requires matching active persistent HTTP replacement",
    );
    rejected(
        conn.execute(
            "UPDATE route_reservations SET request = ?1 WHERE request = ?2",
            [
                http_first.id.as_bytes().as_slice(),
                tcp_first.id.as_bytes().as_slice(),
            ],
        ),
        "route reservation transfer requires matching active persistent HTTP replacement",
    );
}
