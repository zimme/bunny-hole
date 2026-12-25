//! A03 behavior: owner key bootstrap, purpose-separated proofs, one-use challenges,
//! WebAuthn ceremonies, owner sessions and verified owner commands. Synthetic
//! authenticators, a fake clock, deterministic entropy and temporary directories.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use carrothole::Consent;
use carrothole::identity::{
    Entropy, EntropyUnavailable, PublicKey, VerifiedEnrollmentRequest, enrollment_request_message,
};
use carrothole::identity::{
    HostIdentity, OfflineOwnerProof, OwnerKeyCommitment, SEED_LEN, Signature,
};
use carrothole::owner::{
    AUDIT_RETENTION, Assertion, Attestation, Bootstrap, CHALLENGE_LIFETIME, CeremonyId,
    CommandSigner, CreationOptions, MAX_AUDIT_FAILURES, MAX_UNBOUND_CHALLENGES, NewSession,
    ObjectDigest, OwnerAction, OwnerAuthority, OwnerError, ProofRequest, Purpose, RelyingParty,
    RequestOptions, SESSION_ABSOLUTE, SESSION_IDLE, SESSION_ROTATE, VerifiedOwnerCommand,
    WriteSession, check_origin, clear_session_cookie, owner_proof_message, session_cookie,
    webauthn_challenge,
};
use carrothole::policy::{GrantScope, GrantSpec, Hostname, PolicyError};
use carrothole::store::{EnrollmentStatus, HostState, Store, open_host_state};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

const NOW: u64 = 1_800_000_000;
const BUSY: Duration = Duration::from_millis(100);
const RP_ID: &str = "carrothole.example.com";
const ORIGIN: &str = "https://carrothole.example.com";
const UP: u8 = 0x01;
const UV: u8 = 0x04;
const AT: u8 = 0x40;
const ED: u8 = 0x80;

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
            "carrothole-a03-{}-{}-{name}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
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

fn hybrid_key(byte: u8) -> HostIdentity {
    HostIdentity::from_seed(&zeroize::Zeroizing::new([byte; SEED_LEN])).unwrap()
}

fn owner_commitment() -> OwnerKeyCommitment {
    OwnerKeyCommitment::from_public_key(&owner_key().public_key())
}

fn proof_from(key: &HostIdentity, message: &[u8]) -> OfflineOwnerProof {
    OfflineOwnerProof {
        public_key: key.public_key(),
        signature: key.sign(message),
    }
}

fn bad_proof() -> OfflineOwnerProof {
    OfflineOwnerProof {
        public_key: owner_key().public_key(),
        signature: Signature::from_bytes([0; carrothole::identity::SIGNATURE_LEN]),
    }
}

fn public(key: &HostIdentity) -> PublicKey {
    key.public_key()
}

fn rp() -> RelyingParty {
    RelyingParty::for_management_host(RP_ID).unwrap()
}

struct Host {
    _dir: TempDir,
    state_dir: PathBuf,
    state: HostState,
    owner: OwnerAuthority,
    ids: Seeded,
}

impl Host {
    fn new(name: &str) -> Self {
        let dir = TempDir::new(name);
        let state_dir = dir.path().join("state");
        let mut state = open_host_state(&state_dir, &mut Constant(7), BUSY).unwrap();
        let (owner, outcome) =
            OwnerAuthority::bootstrap(&mut state.store, owner_commitment(), rp(), NOW).unwrap();
        assert_eq!(outcome, Bootstrap::Created);
        Self {
            _dir: dir,
            state_dir,
            state,
            owner,
            ids: Seeded(1),
        }
    }

    fn host_key(&self) -> PublicKey {
        self.state.identity.public_key()
    }

    fn sign(&self, request: &ProofRequest) -> OfflineOwnerProof {
        proof_from(&owner_key(), &request.message(&self.host_key()))
    }

    /// Owner key recovery: returns the options of the registration it opens.
    fn recover(&mut self, now: u64) -> CreationOptions {
        let request = self
            .owner
            .begin_recovery(&mut self.state.store, now, &mut self.ids)
            .unwrap();
        let signature = self.sign(&request);
        self.owner
            .finish_recovery(
                &mut self.state.store,
                &request.ceremony,
                &signature,
                now,
                &mut self.ids,
            )
            .unwrap()
    }

    fn register(&mut self, options: &CreationOptions, device: &Authenticator, now: u64) {
        self.register_in(None, options, device, now);
    }

    /// Finish a registration ceremony bound to `session` (the session of the
    /// passkey command that opened it).
    fn register_in(
        &mut self,
        session: Option<&WriteSession>,
        options: &CreationOptions,
        device: &Authenticator,
        now: u64,
    ) {
        let attestation = device.register(options);
        self.owner
            .finish_registration(
                &mut self.state.store,
                session,
                &options.ceremony,
                &attestation,
                now,
            )
            .unwrap();
    }

    fn sign_in(&mut self, device: &mut Authenticator, now: u64) -> Result<NewSession, OwnerError> {
        let options = self
            .owner
            .begin_sign_in(&mut self.state.store, now, &mut self.ids)
            .unwrap();
        let assertion = device.assert(&options.challenge);
        self.owner.finish_sign_in(
            &mut self.state.store,
            &options.ceremony,
            &assertion,
            now,
            &mut self.ids,
        )
    }

    fn write(&mut self, session: &NewSession, now: u64) -> Result<WriteSession, OwnerError> {
        let cookie = session.token.expose();
        let csrf = session.csrf.expose();
        self.owner
            .authenticate_write(
                &mut self.state.store,
                Some(&cookie),
                Some(&csrf),
                Some(ORIGIN),
                now,
                &mut self.ids,
            )
            .map(|check| check.session)
    }

    /// Passkey-verified command in a write session.
    fn command(
        &mut self,
        session: &WriteSession,
        device: &mut Authenticator,
        action: OwnerAction,
        subject: ObjectDigest,
        revision: u64,
        now: u64,
    ) -> Result<VerifiedOwnerCommand, OwnerError> {
        let options = self
            .owner
            .begin_command(
                &mut self.state.store,
                session,
                action,
                subject,
                revision,
                now,
                &mut self.ids,
            )
            .unwrap();
        let assertion = device.assert(&options.challenge);
        self.owner.finish_command(
            &mut self.state.store,
            session,
            &options.ceremony,
            &assertion,
            now,
        )
    }

    /// Owner with one registered passkey and a signed-in session.
    fn with_passkey(name: &str, device: &mut Authenticator) -> (Self, NewSession) {
        let mut host = Self::new(name);
        let options = host.recover(NOW);
        host.register(&options, device, NOW);
        let session = host.sign_in(device, NOW).unwrap();
        (host, session)
    }
}

// ---- Synthetic WebAuthn authenticator ----

enum Key {
    Es256(p256::ecdsa::SigningKey),
    Ed25519(SigningKey),
}

struct Authenticator {
    id: Vec<u8>,
    key: Key,
    /// `None` models an authenticator without a signature counter (always zero).
    counter: Option<u32>,
}

/// Every field of a client response a test may distort.
struct Shape {
    kind: &'static str,
    origin: String,
    rp_id: &'static str,
    flags: u8,
    suffix: &'static str,
}

impl Default for Shape {
    fn default() -> Self {
        Self {
            kind: "webauthn.get",
            origin: ORIGIN.into(),
            rp_id: RP_ID,
            flags: UP | UV,
            suffix: r#","crossOrigin":false"#,
        }
    }
}

impl Authenticator {
    fn es256(seed: u8) -> Self {
        Self {
            id: vec![seed; 32],
            key: Key::Es256(p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap()),
            counter: Some(0),
        }
    }

    fn eddsa(seed: u8) -> Self {
        Self {
            id: vec![seed; 20],
            key: Key::Ed25519(SigningKey::from_bytes(&[seed; 32])),
            counter: None,
        }
    }

    fn cose_key(&self) -> Vec<u8> {
        match &self.key {
            Key::Es256(k) => {
                let point = k.verifying_key().to_sec1_point(false);
                let bytes = point.as_bytes();
                cbor_map(&[
                    (cbor_int(1), cbor_int(2)),
                    (cbor_int(3), cbor_int(-7)),
                    (cbor_int(-1), cbor_int(1)),
                    (cbor_int(-2), cbor_bytes(&bytes[1..33])),
                    (cbor_int(-3), cbor_bytes(&bytes[33..65])),
                ])
            }
            Key::Ed25519(k) => cbor_map(&[
                (cbor_int(1), cbor_int(1)),
                (cbor_int(3), cbor_int(-8)),
                (cbor_int(-1), cbor_int(6)),
                (cbor_int(-2), cbor_bytes(k.verifying_key().as_bytes())),
            ]),
        }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        match &self.key {
            Key::Es256(k) => {
                let signature: p256::ecdsa::Signature =
                    p256::ecdsa::signature::Signer::sign(k, message);
                signature.to_der().as_bytes().to_vec()
            }
            Key::Ed25519(k) => k.sign(message).to_bytes().to_vec(),
        }
    }

    fn register(&self, options: &CreationOptions) -> Attestation {
        self.register_shaped(
            &options.challenge,
            Shape {
                kind: "webauthn.create",
                flags: UP | UV | AT,
                ..Shape::default()
            },
        )
    }

    fn register_shaped(&self, challenge: &[u8; 32], shape: Shape) -> Attestation {
        let mut auth_data = Sha256::digest(shape.rp_id).to_vec();
        auth_data.push(shape.flags);
        auth_data.extend_from_slice(&self.counter.unwrap_or(0).to_be_bytes());
        auth_data.extend_from_slice(&[0; 16]);
        auth_data.extend_from_slice(&(self.id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.id);
        auth_data.extend_from_slice(&self.cose_key());
        Attestation {
            credential_id: self.id.clone(),
            client_data_json: client_data(challenge, &shape),
            attestation_object: cbor_map(&[
                (cbor_text("fmt"), cbor_text("none")),
                (cbor_text("attStmt"), cbor_map(&[])),
                (cbor_text("authData"), cbor_bytes(&auth_data)),
            ]),
        }
    }

    /// A registration response carrying an arbitrary COSE key.
    fn register_cose(&self, options: &CreationOptions, cose: &[u8]) -> Attestation {
        let mut attestation = self.register(options);
        let mut auth_data = Sha256::digest(RP_ID).to_vec();
        auth_data.push(UP | UV | AT);
        auth_data.extend_from_slice(&[0; 4 + 16]);
        auth_data.extend_from_slice(&(self.id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.id);
        auth_data.extend_from_slice(cose);
        attestation.attestation_object = cbor_map(&[
            (cbor_text("fmt"), cbor_text("none")),
            (cbor_text("attStmt"), cbor_map(&[])),
            (cbor_text("authData"), cbor_bytes(&auth_data)),
        ]);
        attestation
    }

    fn assert(&mut self, challenge: &[u8; 32]) -> Assertion {
        self.assert_shaped(challenge, Shape::default())
    }

    fn assert_shaped(&mut self, challenge: &[u8; 32], shape: Shape) -> Assertion {
        if let Some(counter) = &mut self.counter {
            *counter += 1;
        }
        let client_data_json = client_data(challenge, &shape);
        let mut auth_data = Sha256::digest(shape.rp_id).to_vec();
        auth_data.push(shape.flags);
        auth_data.extend_from_slice(&self.counter.unwrap_or(0).to_be_bytes());
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data_json));
        Assertion {
            credential_id: self.id.clone(),
            signature: self.sign(&signed),
            client_data_json,
            authenticator_data: auth_data,
            user_handle: None,
        }
    }
}

fn client_data(challenge: &[u8; 32], shape: &Shape) -> Vec<u8> {
    format!(
        r#"{{"type":"{}","challenge":"{}","origin":"{}"{}}}"#,
        shape.kind,
        b64url(challenge),
        shape.origin,
        shape.suffix
    )
    .into_bytes()
}

/// Independent base64url (no padding) for fixtures.
fn b64url(bytes: &[u8]) -> String {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut bits = 0u32;
    let mut width = 0;
    let mut out = String::new();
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

type Distort<T> = Box<dyn Fn(&mut T)>;

// ---- Bootstrap and proofs ----

#[test]
fn owner_key_bootstrap_is_bound_and_a_changed_key_revokes_all_owner_access() {
    let mut device = Authenticator::es256(3);
    let (mut host, session) = Host::with_passkey("bootstrap", &mut device);
    let host_key = host.host_key();

    // The host signing key can never act as the owner key.
    assert_eq!(
        OwnerAuthority::bootstrap(
            &mut host.state.store,
            OwnerKeyCommitment::from_public_key(&host_key),
            rp(),
            NOW
        )
        .unwrap_err(),
        OwnerError::OwnerKeyIsHostKey
    );
    let (_, again) =
        OwnerAuthority::bootstrap(&mut host.state.store, owner_commitment(), rp(), NOW).unwrap();
    assert_eq!(again, Bootstrap::Unchanged);

    // A different configured key revokes every passkey and session.
    let replacement = hybrid_key(10);
    let (rotated, outcome) = OwnerAuthority::bootstrap(
        &mut host.state.store,
        OwnerKeyCommitment::from_public_key(&replacement.public_key()),
        rp(),
        NOW + 1,
    )
    .unwrap();
    assert_eq!(outcome, Bootstrap::Rotated);
    host.owner = rotated;
    assert_eq!(
        host.write(&session, NOW + 2).unwrap_err(),
        OwnerError::NoSession
    );
    assert_eq!(
        host.sign_in(&mut device, NOW + 2).unwrap_err(),
        OwnerError::RevokedCredential
    );
    // The old offline key no longer authorizes recovery; the new one does.
    let request = host
        .owner
        .begin_recovery(&mut host.state.store, NOW + 3, &mut Seeded(900))
        .unwrap();
    let old = host.sign(&request);
    assert_eq!(
        host.owner
            .finish_recovery(
                &mut host.state.store,
                &request.ceremony,
                &old,
                NOW + 3,
                &mut Seeded(901)
            )
            .unwrap_err(),
        OwnerError::BadProof
    );
    let request = host
        .owner
        .begin_recovery(&mut host.state.store, NOW + 3, &mut Seeded(902))
        .unwrap();
    let signature = proof_from(&replacement, &request.message(&host_key));
    host.owner
        .finish_recovery(
            &mut host.state.store,
            &request.ceremony,
            &signature,
            NOW + 3,
            &mut Seeded(903),
        )
        .unwrap();
}

#[test]
fn proof_messages_bind_every_field_and_are_length_delimited() {
    let host = public(&hybrid_key(1));
    let scope = carrothole::owner::ProofScope {
        purpose: Purpose::Command,
        action: Some(OwnerAction::ApproveEnrollment),
        subject: Some(ObjectDigest([4; 32])),
        revision: 7,
    };
    let base = owner_proof_message(&host, &scope, &[5; 32], 99);
    let other_host = public(&hybrid_key(2));
    let variants = [
        owner_proof_message(&other_host, &scope, &[5; 32], 99),
        owner_proof_message(
            &host,
            &carrothole::owner::ProofScope {
                purpose: Purpose::Recovery,
                ..scope
            },
            &[5; 32],
            99,
        ),
        owner_proof_message(
            &host,
            &carrothole::owner::ProofScope {
                action: Some(OwnerAction::RevokeEnrollment),
                ..scope
            },
            &[5; 32],
            99,
        ),
        owner_proof_message(
            &host,
            &carrothole::owner::ProofScope {
                action: None,
                ..scope
            },
            &[5; 32],
            99,
        ),
        owner_proof_message(
            &host,
            &carrothole::owner::ProofScope {
                subject: Some(ObjectDigest([6; 32])),
                ..scope
            },
            &[5; 32],
            99,
        ),
        owner_proof_message(
            &host,
            &carrothole::owner::ProofScope {
                revision: 8,
                ..scope
            },
            &[5; 32],
            99,
        ),
        owner_proof_message(&host, &scope, &[6; 32], 99),
        owner_proof_message(&host, &scope, &[5; 32], 100),
    ];
    for variant in &variants {
        assert_ne!(variant, &base);
        assert_ne!(webauthn_challenge(variant), webauthn_challenge(&base));
    }
    assert!(base.starts_with(b"\x00\x19carrothole/owner-proof/v2\x00\x07command"));
}

#[test]
fn owner_key_proof_for_another_purpose_is_rejected() {
    let mut host = Host::new("purpose");
    let subject = ObjectDigest([1; 32]);
    let request = host
        .owner
        .begin_key_command(
            &mut host.state.store,
            OwnerAction::ApproveEnrollment,
            subject,
            3,
            NOW,
            &mut Seeded(50),
        )
        .unwrap();
    // Same host, action, subject, revision, nonce and expiry: only the purpose differs.
    let mut wrong = request.scope;
    wrong.purpose = Purpose::Recovery;
    let message = owner_proof_message(&host.host_key(), &wrong, &request.nonce, request.expires_at);
    let signature = proof_from(&owner_key(), &message);
    assert_eq!(
        host.owner
            .finish_key_command(&mut host.state.store, &request.ceremony, &signature, NOW)
            .unwrap_err(),
        OwnerError::BadProof
    );

    // A recovery proof cannot be finished as a command and vice versa.
    let recovery = host
        .owner
        .begin_recovery(&mut host.state.store, NOW, &mut Seeded(60))
        .unwrap();
    let signature = host.sign(&recovery);
    assert_eq!(
        host.owner
            .finish_key_command(&mut host.state.store, &recovery.ceremony, &signature, NOW)
            .unwrap_err(),
        OwnerError::WrongPurpose
    );
    let command = host
        .owner
        .begin_key_command(
            &mut host.state.store,
            OwnerAction::RemovePasskey,
            subject,
            0,
            NOW,
            &mut Seeded(70),
        )
        .unwrap();
    let signature = host.sign(&command);
    assert_eq!(
        host.owner
            .finish_recovery(
                &mut host.state.store,
                &command.ceremony,
                &signature,
                NOW,
                &mut Seeded(71)
            )
            .unwrap_err(),
        OwnerError::WrongPurpose
    );
    // Recovery is never issued as a command.
    assert_eq!(
        host.owner
            .begin_key_command(
                &mut host.state.store,
                OwnerAction::RecoverAccess,
                subject,
                0,
                NOW,
                &mut Seeded(72)
            )
            .unwrap_err(),
        OwnerError::WrongPurpose
    );
}

#[test]
fn a_device_proof_is_never_accepted_as_an_owner_proof() {
    let mut host = Host::new("device-proof");
    let host_key = host.host_key();
    let device = hybrid_key(21);

    // The owner key signing a device enrollment message (as if used as a device).
    let request = host
        .owner
        .begin_key_command(
            &mut host.state.store,
            OwnerAction::ApproveEnrollment,
            ObjectDigest([2; 32]),
            0,
            NOW,
            &mut Seeded(80),
        )
        .unwrap();
    let device_message =
        enrollment_request_message(&host_key, &public(&owner_key()), "laptop", NOW);
    let signature = proof_from(&owner_key(), &device_message);
    assert_eq!(
        host.owner
            .finish_key_command(&mut host.state.store, &request.ceremony, &signature, NOW)
            .unwrap_err(),
        OwnerError::BadProof
    );

    // A device key signing the exact owner message.
    let request = host
        .owner
        .begin_key_command(
            &mut host.state.store,
            OwnerAction::ApproveEnrollment,
            ObjectDigest([2; 32]),
            0,
            NOW,
            &mut Seeded(81),
        )
        .unwrap();
    let signature = proof_from(&device, &request.message(&host_key));
    assert_eq!(
        host.owner
            .finish_key_command(&mut host.state.store, &request.ceremony, &signature, NOW)
            .unwrap_err(),
        OwnerError::BadProof
    );

    // A sign-in assertion cannot complete a command ceremony.
    let mut passkey = Authenticator::es256(4);
    let (mut host, session) = Host::with_passkey("device-proof-passkey", &mut passkey);
    let write = host.write(&session, NOW).unwrap();
    let sign_in = host
        .owner
        .begin_sign_in(&mut host.state.store, NOW, &mut Seeded(82))
        .unwrap();
    let command = host
        .owner
        .begin_command(
            &mut host.state.store,
            &write,
            OwnerAction::ApproveEnrollment,
            ObjectDigest([2; 32]),
            0,
            NOW,
            &mut Seeded(83),
        )
        .unwrap();
    let assertion = passkey.assert(&sign_in.challenge);
    assert_eq!(
        host.owner
            .finish_command(
                &mut host.state.store,
                &write,
                &command.ceremony,
                &assertion,
                NOW
            )
            .unwrap_err(),
        OwnerError::WrongChallenge
    );
}

// ---- Challenges ----

#[test]
fn challenge_is_single_use_even_after_success() {
    let mut host = Host::new("single-use");
    let request = host
        .owner
        .begin_key_command(
            &mut host.state.store,
            OwnerAction::ApproveEnrollment,
            ObjectDigest([3; 32]),
            1,
            NOW,
            &mut Seeded(100),
        )
        .unwrap();
    let signature = host.sign(&request);
    let command = host
        .owner
        .finish_key_command(&mut host.state.store, &request.ceremony, &signature, NOW)
        .unwrap();
    assert_eq!(command.action(), OwnerAction::ApproveEnrollment);
    assert_eq!(command.subject(), &ObjectDigest([3; 32]));
    assert_eq!(command.expected_revision(), 1);
    assert_eq!(
        host.owner
            .finish_key_command(&mut host.state.store, &request.ceremony, &signature, NOW)
            .unwrap_err(),
        OwnerError::UnknownCeremony
    );

    // The same for a passkey sign-in replay.
    let mut device = Authenticator::eddsa(5);
    let (mut host, _) = Host::with_passkey("single-use-passkey", &mut device);
    let options = host
        .owner
        .begin_sign_in(&mut host.state.store, NOW, &mut Seeded(101))
        .unwrap();
    let assertion = device.assert(&options.challenge);
    host.owner
        .finish_sign_in(
            &mut host.state.store,
            &options.ceremony,
            &assertion,
            NOW,
            &mut Seeded(102),
        )
        .unwrap();
    assert_eq!(
        host.owner
            .finish_sign_in(
                &mut host.state.store,
                &options.ceremony,
                &assertion,
                NOW,
                &mut Seeded(103)
            )
            .unwrap_err(),
        OwnerError::UnknownCeremony
    );
}

#[test]
fn a_failed_ceremony_still_consumes_its_challenge() {
    let mut host = Host::new("failed");
    let request = host
        .owner
        .begin_recovery(&mut host.state.store, NOW, &mut Seeded(110))
        .unwrap();
    assert_eq!(
        host.owner
            .finish_recovery(
                &mut host.state.store,
                &request.ceremony,
                &bad_proof(),
                NOW,
                &mut Seeded(111)
            )
            .unwrap_err(),
        OwnerError::BadProof
    );
    let signature = host.sign(&request);
    assert_eq!(
        host.owner
            .finish_recovery(
                &mut host.state.store,
                &request.ceremony,
                &signature,
                NOW,
                &mut Seeded(112)
            )
            .unwrap_err(),
        OwnerError::UnknownCeremony
    );

    // Passkey: a wrong origin consumes the ceremony; the correct retry fails.
    let mut device = Authenticator::es256(6);
    let (mut host, _) = Host::with_passkey("failed-passkey", &mut device);
    let options = host
        .owner
        .begin_sign_in(&mut host.state.store, NOW, &mut Seeded(113))
        .unwrap();
    let bad = device.assert_shaped(
        &options.challenge,
        Shape {
            origin: "https://evil.example.com".into(),
            ..Shape::default()
        },
    );
    assert_eq!(
        host.owner
            .finish_sign_in(
                &mut host.state.store,
                &options.ceremony,
                &bad,
                NOW,
                &mut Seeded(114)
            )
            .unwrap_err(),
        OwnerError::WrongOrigin
    );
    let good = device.assert(&options.challenge);
    assert_eq!(
        host.owner
            .finish_sign_in(
                &mut host.state.store,
                &options.ceremony,
                &good,
                NOW,
                &mut Seeded(115)
            )
            .unwrap_err(),
        OwnerError::UnknownCeremony
    );

    // Registration: a malformed attestation consumes the registration ceremony.
    let options = host.recover(NOW + 1);
    let mut broken = device.register(&options);
    broken.attestation_object.push(0);
    assert_eq!(
        host.owner
            .finish_registration(
                &mut host.state.store,
                None,
                &options.ceremony,
                &broken,
                NOW + 1
            )
            .unwrap_err(),
        OwnerError::Malformed
    );
    let mut fresh = Authenticator::es256(7);
    let attestation = fresh.register(&options);
    assert_eq!(
        host.owner
            .finish_registration(
                &mut host.state.store,
                None,
                &options.ceremony,
                &attestation,
                NOW + 1
            )
            .unwrap_err(),
        OwnerError::UnknownCeremony
    );
    let _ = fresh.assert(&[0; 32]);
}

#[test]
fn challenges_expire_and_unbound_ones_are_bounded() {
    let mut host = Host::new("expiry");
    let request = host
        .owner
        .begin_key_command(
            &mut host.state.store,
            OwnerAction::ApproveEnrollment,
            ObjectDigest([1; 32]),
            0,
            NOW,
            &mut Seeded(120),
        )
        .unwrap();
    assert_eq!(request.expires_at, NOW + CHALLENGE_LIFETIME);
    let signature = host.sign(&request);
    assert_eq!(
        host.owner
            .finish_key_command(
                &mut host.state.store,
                &request.ceremony,
                &signature,
                request.expires_at
            )
            .unwrap_err(),
        OwnerError::UnknownCeremony
    );
    let request = host
        .owner
        .begin_key_command(
            &mut host.state.store,
            OwnerAction::ApproveEnrollment,
            ObjectDigest([1; 32]),
            0,
            NOW,
            &mut Seeded(121),
        )
        .unwrap();
    let signature = host.sign(&request);
    host.owner
        .finish_key_command(
            &mut host.state.store,
            &request.ceremony,
            &signature,
            request.expires_at - 1,
        )
        .unwrap();

    // Unbound challenges are capped per purpose. A full pool refuses new challenges
    // instead of evicting, so a flood cannot displace the owner's own challenge, and
    // sign-in and recovery pools cannot exhaust each other.
    let mut device = Authenticator::eddsa(8);
    let (mut host, _) = Host::with_passkey("pools", &mut device);
    let mut entropy = Seeded(1000);
    let owner_sign_in = host
        .owner
        .begin_sign_in(&mut host.state.store, NOW, &mut entropy)
        .unwrap();
    for _ in 1..MAX_UNBOUND_CHALLENGES {
        host.owner
            .begin_sign_in(&mut host.state.store, NOW, &mut entropy)
            .unwrap();
    }
    assert_eq!(
        host.owner
            .begin_sign_in(&mut host.state.store, NOW, &mut entropy)
            .unwrap_err(),
        OwnerError::Busy
    );
    // A full sign-in pool does not block recovery.
    let owner_recovery = host
        .owner
        .begin_recovery(&mut host.state.store, NOW, &mut entropy)
        .unwrap();
    for _ in 1..MAX_UNBOUND_CHALLENGES {
        host.owner
            .begin_recovery(&mut host.state.store, NOW, &mut entropy)
            .unwrap();
    }
    assert_eq!(
        host.owner
            .begin_recovery(&mut host.state.store, NOW, &mut entropy)
            .unwrap_err(),
        OwnerError::Busy
    );
    // The owner's challenges survived both floods.
    let assertion = device.assert(&owner_sign_in.challenge);
    host.owner
        .finish_sign_in(
            &mut host.state.store,
            &owner_sign_in.ceremony,
            &assertion,
            NOW + 1,
            &mut entropy,
        )
        .unwrap();
    // A full recovery pool does not block sign-in (the used slot is free again).
    host.owner
        .begin_sign_in(&mut host.state.store, NOW + 1, &mut entropy)
        .unwrap();
    let signature = host.sign(&owner_recovery);
    host.owner
        .finish_recovery(
            &mut host.state.store,
            &owner_recovery.ceremony,
            &signature,
            NOW + 2,
            &mut entropy,
        )
        .unwrap();
    // Expired challenges are reaped before the cap is applied.
    for _ in 0..MAX_UNBOUND_CHALLENGES {
        host.owner
            .begin_sign_in(
                &mut host.state.store,
                NOW + CHALLENGE_LIFETIME + 1,
                &mut entropy,
            )
            .unwrap();
    }
}

#[test]
fn simultaneous_approvals_have_exactly_one_winner() {
    let mut host = Host::new("race");
    let host_key = host.host_key();
    let device = hybrid_key(30);
    let device_public = public(&device);
    let message = enrollment_request_message(&host_key, &device_public, "laptop", NOW);
    let request = VerifiedEnrollmentRequest::verify(
        &host_key,
        device_public.as_bytes(),
        "laptop",
        NOW,
        &device.sign(&message),
        NOW,
    )
    .unwrap();
    let view = host
        .state
        .store
        .request_enrollment(&request, NOW, &mut Seeded(130))
        .unwrap();
    let subject = ObjectDigest::enrollment(&view);

    // Two requests race to finish the same ceremony with the same valid proof.
    let proof = host
        .owner
        .begin_key_command(
            &mut host.state.store,
            OwnerAction::ApproveEnrollment,
            subject,
            0,
            NOW,
            &mut Seeded(131),
        )
        .unwrap();
    let signature = host.sign(&proof);
    // Two independently verified commands race to approve the same enrollment.
    let other = host
        .owner
        .begin_key_command(
            &mut host.state.store,
            OwnerAction::ApproveEnrollment,
            subject,
            0,
            NOW,
            &mut Seeded(132),
        )
        .unwrap();
    let other_signature = host.sign(&other);
    let other_command = host
        .owner
        .finish_key_command(
            &mut host.state.store,
            &other.ceremony,
            &other_signature,
            NOW,
        )
        .unwrap();

    let owner = &host.owner;
    let store = Mutex::new(&mut host.state.store);
    let (store, proof, signature) = (&store, &proof, &signature);
    let finished: Vec<Result<VerifiedOwnerCommand, OwnerError>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..2)
            .map(|_| {
                s.spawn(move || {
                    owner.finish_key_command(
                        &mut store.lock().unwrap(),
                        &proof.ceremony,
                        signature,
                        NOW,
                    )
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(finished.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(
        finished
            .iter()
            .any(|r| matches!(r, Err(OwnerError::UnknownCeremony)))
    );
    let winner = finished.into_iter().find_map(Result::ok).unwrap();

    let id = view.id;
    let approvals: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = [winner, other_command]
            .into_iter()
            .map(|command| {
                s.spawn(move || {
                    assert_eq!(command.subject(), &subject);
                    store.lock().unwrap().approve_device(command, &id, NOW + 1)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    // The first approval advances the revision; the second command is then stale.
    assert_eq!(approvals.iter().filter(|r| r == &&Ok(1)).count(), 1);
    assert!(approvals.contains(&Err(PolicyError::StaleRevision)));
    let owner_command = |host: &mut Host| {
        let request = host
            .owner
            .begin_key_command(
                &mut host.state.store,
                OwnerAction::ApproveEnrollment,
                subject,
                1,
                NOW + 1,
                &mut Seeded(133),
            )
            .unwrap();
        let signature = host.sign(&request);
        host.owner
            .finish_key_command(
                &mut host.state.store,
                &request.ceremony,
                &signature,
                NOW + 1,
            )
            .unwrap()
    };
    let reader = owner_command(&mut host);
    assert_eq!(
        host.state
            .store
            .owner_enrollment_status(reader.owner(), &id, NOW + 1)
            .unwrap()
            .status,
        EnrollmentStatus::Active
    );
    assert_eq!(
        host.state.store.approve_device(reader, &id, NOW + 1),
        Err(PolicyError::AlreadyActive)
    );
}

// ---- WebAuthn verification ----

#[test]
fn recovery_registers_passkeys_of_each_algorithm_and_sign_in_issues_a_session() {
    for (name, mut device) in [
        ("es256", Authenticator::es256(11)),
        ("eddsa", Authenticator::eddsa(12)),
    ] {
        let mut host = Host::new(name);
        let options = host.recover(NOW);
        assert_eq!(options.rp_id, RP_ID);
        assert_eq!(options.algorithms, [-7, -8]);
        assert!(options.exclude_credentials.is_empty());
        host.register(&options, &device, NOW);
        let session = host.sign_in(&mut device, NOW + 1).unwrap();
        assert_eq!(session.expires_at, NOW + 1 + SESSION_ABSOLUTE);
        let check = host
            .owner
            .authenticate(
                &mut host.state.store,
                Some(&session.token.expose()),
                NOW + 2,
                &mut Seeded(140),
            )
            .unwrap();
        assert!(check.rotated.is_none());
        let credentials = host
            .owner
            .credentials(&host.state.store, &check.session)
            .unwrap();
        assert_eq!(credentials.len(), 1);
        assert_eq!(credentials[0].credential_id, device.id);
        assert!(credentials[0].active);
        // Recovery revokes every passkey, so nothing is excluded afterwards.
        let options = host.recover(NOW + 3);
        assert!(
            options.exclude_credentials.is_empty(),
            "recovery revoked it"
        );
    }
}

#[test]
fn ceremony_origin_rp_id_type_and_context_must_match_exactly() {
    let mut device = Authenticator::es256(13);
    let (mut host, _) = Host::with_passkey("ceremony-origin", &mut device);
    let cases: [(Shape, OwnerError); 8] = [
        (
            Shape {
                origin: "https://evil.example.com".into(),
                ..Shape::default()
            },
            OwnerError::WrongOrigin,
        ),
        (
            Shape {
                origin: "https://carrothole.example.com:8443".into(),
                ..Shape::default()
            },
            OwnerError::WrongOrigin,
        ),
        (
            Shape {
                origin: "http://carrothole.example.com".into(),
                ..Shape::default()
            },
            OwnerError::WrongOrigin,
        ),
        (
            Shape {
                origin: "https://CARROTHOLE.example.com".into(),
                ..Shape::default()
            },
            OwnerError::WrongOrigin,
        ),
        (
            Shape {
                rp_id: "example.com",
                ..Shape::default()
            },
            OwnerError::WrongRpId,
        ),
        (
            Shape {
                kind: "webauthn.create",
                ..Shape::default()
            },
            OwnerError::WrongChallenge,
        ),
        (
            Shape {
                suffix: r#","crossOrigin":true"#,
                ..Shape::default()
            },
            OwnerError::CrossOrigin,
        ),
        (
            Shape {
                suffix: r#","crossOrigin":false,"topOrigin":"https://evil.example.com""#,
                ..Shape::default()
            },
            OwnerError::CrossOrigin,
        ),
    ];
    for (i, (shape, expected)) in cases.into_iter().enumerate() {
        let options = host
            .owner
            .begin_sign_in(&mut host.state.store, NOW, &mut Seeded(200 + i as u32))
            .unwrap();
        let assertion = device.assert_shaped(&options.challenge, shape);
        assert_eq!(
            host.owner
                .finish_sign_in(
                    &mut host.state.store,
                    &options.ceremony,
                    &assertion,
                    NOW,
                    &mut Seeded(300)
                )
                .unwrap_err(),
            expected,
            "case {i}"
        );
    }
    // Registration client data is held to the same origin.
    let options = host.recover(NOW + 1);
    let mut fresh = Authenticator::es256(14);
    let attestation = fresh.register_shaped(
        &options.challenge,
        Shape {
            kind: "webauthn.create",
            origin: "https://evil.example.com".into(),
            flags: UP | UV | AT,
            ..Shape::default()
        },
    );
    assert_eq!(
        host.owner
            .finish_registration(
                &mut host.state.store,
                None,
                &options.ceremony,
                &attestation,
                NOW + 1
            )
            .unwrap_err(),
        OwnerError::WrongOrigin
    );
    let _ = fresh.assert(&[0; 32]);
}

#[test]
fn user_verification_and_presence_are_required() {
    let mut device = Authenticator::es256(15);
    let (mut host, _) = Host::with_passkey("uv", &mut device);
    for (i, (flags, expected)) in [
        (UP, OwnerError::UserVerification),
        (UV, OwnerError::UserPresence),
    ]
    .into_iter()
    .enumerate()
    {
        let options = host
            .owner
            .begin_sign_in(&mut host.state.store, NOW, &mut Seeded(400 + i as u32))
            .unwrap();
        let assertion = device.assert_shaped(
            &options.challenge,
            Shape {
                flags,
                ..Shape::default()
            },
        );
        assert_eq!(
            host.owner
                .finish_sign_in(
                    &mut host.state.store,
                    &options.ceremony,
                    &assertion,
                    NOW,
                    &mut Seeded(410)
                )
                .unwrap_err(),
            expected
        );
    }
    // Registration without user verification is rejected too.
    let options = host.recover(NOW + 1);
    let fresh = Authenticator::es256(16);
    let attestation = fresh.register_shaped(
        &options.challenge,
        Shape {
            kind: "webauthn.create",
            flags: UP | AT,
            ..Shape::default()
        },
    );
    assert_eq!(
        host.owner
            .finish_registration(
                &mut host.state.store,
                None,
                &options.ceremony,
                &attestation,
                NOW + 1
            )
            .unwrap_err(),
        OwnerError::UserVerification
    );
}

#[test]
fn signature_counter_must_advance_unless_the_authenticator_has_none() {
    let mut device = Authenticator::es256(17);
    let (mut host, session) = Host::with_passkey("counter", &mut device);
    // Sign-in raised the counter to 1. A cloned authenticator replays lower or equal.
    device.counter = Some(0);
    assert_eq!(
        host.sign_in(&mut device, NOW).unwrap_err(),
        OwnerError::CounterRegression
    );
    device.counter = Some(41);
    host.sign_in(&mut device, NOW).unwrap();
    device.counter = Some(41);
    assert_eq!(
        host.sign_in(&mut device, NOW).unwrap_err(),
        OwnerError::CounterRegression
    );
    let check = host
        .owner
        .authenticate(
            &mut host.state.store,
            Some(&session.token.expose()),
            NOW,
            &mut Seeded(500),
        )
        .unwrap();
    let stored = host
        .owner
        .credentials(&host.state.store, &check.session)
        .unwrap();
    assert_eq!(stored[0].sign_count, 42);

    // An authenticator that never counts stays at zero and keeps working.
    let mut counterless = Authenticator::eddsa(18);
    let (mut host, _) = Host::with_passkey("counterless", &mut counterless);
    host.sign_in(&mut counterless, NOW + 1).unwrap();
    host.sign_in(&mut counterless, NOW + 2).unwrap();
}

#[test]
fn malformed_and_unsupported_responses_are_rejected() {
    let mut host = Host::new("malformed");
    let device = Authenticator::es256(19);
    let cases: Vec<(Distort<Attestation>, OwnerError)> = vec![
        (Box::new(|a| a.credential_id[0] ^= 1), OwnerError::Malformed),
        (
            Box::new(|a| a.attestation_object.push(0)),
            OwnerError::Malformed,
        ),
        (
            Box::new(|a| a.client_data_json = vec![b'{'; 5000]),
            OwnerError::Malformed,
        ),
        (
            Box::new(|a| {
                // RS256 COSE key: unsupported algorithm.
                let rsa = cbor_map(&[
                    (cbor_int(1), cbor_int(3)),
                    (cbor_int(3), cbor_int(-257)),
                    (cbor_int(-1), cbor_bytes(&[1; 32])),
                    (cbor_int(-2), cbor_bytes(&[1, 0, 1])),
                ]);
                let mut auth_data = Sha256::digest(RP_ID).to_vec();
                auth_data.push(UP | UV | AT);
                auth_data.extend_from_slice(&[0; 4 + 16]);
                auth_data.extend_from_slice(&(a.credential_id.len() as u16).to_be_bytes());
                auth_data.extend_from_slice(&a.credential_id.clone());
                auth_data.extend_from_slice(&rsa);
                a.attestation_object = cbor_map(&[
                    (cbor_text("fmt"), cbor_text("none")),
                    (cbor_text("attStmt"), cbor_map(&[])),
                    (cbor_text("authData"), cbor_bytes(&auth_data)),
                ]);
            }),
            OwnerError::UnsupportedAlgorithm,
        ),
        (
            Box::new(|a| {
                // Duplicate map key in the attestation object.
                a.attestation_object = cbor_map(&[
                    (cbor_text("fmt"), cbor_text("none")),
                    (cbor_text("fmt"), cbor_text("none")),
                    (cbor_text("attStmt"), cbor_map(&[])),
                ]);
            }),
            OwnerError::Malformed,
        ),
    ];
    for (i, (distort, expected)) in cases.into_iter().enumerate() {
        let options = host.recover(NOW + i as u64);
        let mut attestation = device.register(&options);
        distort(&mut attestation);
        assert_eq!(
            host.owner
                .finish_registration(
                    &mut host.state.store,
                    None,
                    &options.ceremony,
                    &attestation,
                    NOW + i as u64
                )
                .unwrap_err(),
            expected,
            "case {i}"
        );
    }
    // Assertion: oversized signature and a different user handle.
    let options = host.recover(NOW + 10);
    let mut device = Authenticator::es256(20);
    host.register(&options, &device, NOW + 10);
    for (i, (distort, expected)) in [
        (
            Box::new(|a: &mut Assertion| a.signature = vec![0; 200]) as Box<dyn Fn(&mut Assertion)>,
            OwnerError::Malformed,
        ),
        (
            Box::new(|a: &mut Assertion| a.user_handle = Some(vec![0; 16])),
            OwnerError::WrongUser,
        ),
        (
            Box::new(|a: &mut Assertion| a.signature[8] ^= 1),
            OwnerError::BadSignature,
        ),
        (
            Box::new(|a: &mut Assertion| a.credential_id = vec![1; 32]),
            OwnerError::UnknownCredential,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let options = host
            .owner
            .begin_sign_in(&mut host.state.store, NOW + 11, &mut Seeded(600 + i as u32))
            .unwrap();
        let mut assertion = device.assert(&options.challenge);
        distort(&mut assertion);
        assert_eq!(
            host.owner
                .finish_sign_in(
                    &mut host.state.store,
                    &options.ceremony,
                    &assertion,
                    NOW + 11,
                    &mut Seeded(610)
                )
                .unwrap_err(),
            expected,
            "assertion case {i}"
        );
    }
    // The owner's own user handle is accepted.
    let options = host
        .owner
        .begin_sign_in(&mut host.state.store, NOW + 12, &mut Seeded(620))
        .unwrap();
    let mut assertion = device.assert(&options.challenge);
    assertion.user_handle = Some(host.owner.user_id().to_vec());
    host.owner
        .finish_sign_in(
            &mut host.state.store,
            &options.ceremony,
            &assertion,
            NOW + 12,
            &mut Seeded(621),
        )
        .unwrap();
}

#[test]
fn extension_data_is_accepted_only_as_a_trailing_map() {
    let mut device = Authenticator::es256(22);
    let (mut host, _) = Host::with_passkey("extensions", &mut device);
    for (i, (tail, ok)) in [(cbor_map(&[]), true), (cbor_int(1), false), (vec![], false)]
        .into_iter()
        .enumerate()
    {
        let options = host
            .owner
            .begin_sign_in(&mut host.state.store, NOW, &mut Seeded(700 + i as u32))
            .unwrap();
        let mut assertion = device.assert_shaped(
            &options.challenge,
            Shape {
                flags: UP | UV | ED,
                ..Shape::default()
            },
        );
        assertion.authenticator_data.extend_from_slice(&tail);
        // Re-sign over the extended data, as a real authenticator would.
        let mut signed = assertion.authenticator_data.clone();
        signed.extend_from_slice(&Sha256::digest(&assertion.client_data_json));
        assertion.signature = device.sign(&signed);
        let result = host.owner.finish_sign_in(
            &mut host.state.store,
            &options.ceremony,
            &assertion,
            NOW,
            &mut Seeded(710),
        );
        assert_eq!(result.is_ok(), ok, "case {i}: {result:?}");
    }
}

// ---- Credentials, revocation and recovery ----

#[test]
fn revoked_credential_cannot_sign_in_and_its_sessions_end() {
    let mut first = Authenticator::es256(23);
    let (mut host, first_session) = Host::with_passkey("revoke", &mut first);

    // Add a second passkey through a passkey-verified command.
    let write = host.write(&first_session, NOW).unwrap();
    let (set, revision) = host.owner.credential_set(&host.state.store).unwrap();
    let command = host
        .command(
            &write,
            &mut first,
            OwnerAction::RegisterPasskey,
            set,
            revision,
            NOW,
        )
        .unwrap();
    let options = host
        .owner
        .begin_registration(&mut host.state.store, command, NOW, &mut Seeded(800))
        .unwrap();
    assert_eq!(options.exclude_credentials, vec![first.id.clone()]);
    let mut second = Authenticator::eddsa(24);
    host.register_in(Some(&write), &options, &second, NOW);
    let second_session = host.sign_in(&mut second, NOW + 1).unwrap();

    // Remove the first passkey from the second session.
    let write = host.write(&second_session, NOW + 2).unwrap();
    let check = host
        .owner
        .authenticate(
            &mut host.state.store,
            Some(&second_session.token.expose()),
            NOW + 2,
            &mut Seeded(801),
        )
        .unwrap();
    let target = host
        .owner
        .credentials(&host.state.store, &check.session)
        .unwrap()
        .into_iter()
        .find(|c| c.credential_id == first.id)
        .unwrap();
    let (_, revision) = host.owner.credential_set(&host.state.store).unwrap();
    let command = host
        .command(
            &write,
            &mut second,
            OwnerAction::RemovePasskey,
            target.digest,
            revision,
            NOW + 2,
        )
        .unwrap();
    host.owner
        .remove_credential(&mut host.state.store, command, NOW + 2)
        .unwrap();

    assert_eq!(
        host.write(&first_session, NOW + 3).unwrap_err(),
        OwnerError::NoSession
    );
    assert_eq!(
        host.owner
            .authenticate(
                &mut host.state.store,
                Some(&first_session.token.expose()),
                NOW + 3,
                &mut Seeded(802)
            )
            .unwrap_err(),
        OwnerError::NoSession
    );
    assert_eq!(
        host.sign_in(&mut first, NOW + 3).unwrap_err(),
        OwnerError::RevokedCredential
    );
    host.write(&second_session, NOW + 3).unwrap();

    // A removed credential ID can never be registered again.
    let write = host.write(&second_session, NOW + 4).unwrap();
    let (set, revision) = host.owner.credential_set(&host.state.store).unwrap();
    let command = host
        .command(
            &write,
            &mut second,
            OwnerAction::RegisterPasskey,
            set,
            revision,
            NOW + 4,
        )
        .unwrap();
    let options = host
        .owner
        .begin_registration(&mut host.state.store, command, NOW + 4, &mut Seeded(803))
        .unwrap();
    let attestation = first.register(&options);
    assert_eq!(
        host.owner
            .finish_registration(
                &mut host.state.store,
                Some(&write),
                &options.ceremony,
                &attestation,
                NOW + 4
            )
            .unwrap_err(),
        OwnerError::DuplicateCredential
    );
}

#[test]
fn stale_revisions_are_rejected() {
    let mut first = Authenticator::es256(25);
    let (mut host, session) = Host::with_passkey("stale", &mut first);
    let write = host.write(&session, NOW).unwrap();
    let (set, revision) = host.owner.credential_set(&host.state.store).unwrap();

    // Two registration commands prepared against the same revision.
    let one = host
        .command(
            &write,
            &mut first,
            OwnerAction::RegisterPasskey,
            set,
            revision,
            NOW,
        )
        .unwrap();
    let two = host
        .command(
            &write,
            &mut first,
            OwnerAction::RegisterPasskey,
            set,
            revision,
            NOW,
        )
        .unwrap();
    let options = host
        .owner
        .begin_registration(&mut host.state.store, one, NOW, &mut Seeded(900))
        .unwrap();
    host.register_in(Some(&write), &options, &Authenticator::eddsa(26), NOW);
    assert_eq!(
        host.owner
            .begin_registration(&mut host.state.store, two, NOW, &mut Seeded(901))
            .unwrap_err(),
        OwnerError::StaleRevision
    );

    // A removal command for an old revision is stale even for an existing passkey.
    let check = host
        .owner
        .authenticate(
            &mut host.state.store,
            Some(&session.token.expose()),
            NOW,
            &mut Seeded(902),
        )
        .unwrap();
    let target = host
        .owner
        .credentials(&host.state.store, &check.session)
        .unwrap()[1]
        .clone();
    let command = host
        .command(
            &write,
            &mut first,
            OwnerAction::RemovePasskey,
            target.digest,
            revision,
            NOW,
        )
        .unwrap();
    assert_eq!(
        host.owner
            .remove_credential(&mut host.state.store, command, NOW)
            .unwrap_err(),
        OwnerError::StaleRevision
    );

    // A recovery proof taken before a change cannot be finished after it.
    let recovery = host
        .owner
        .begin_recovery(&mut host.state.store, NOW, &mut Seeded(903))
        .unwrap();
    let signature = host.sign(&recovery);
    let (_, current) = host.owner.credential_set(&host.state.store).unwrap();
    let command = host
        .command(
            &write,
            &mut first,
            OwnerAction::RemovePasskey,
            target.digest,
            current,
            NOW,
        )
        .unwrap();
    host.owner
        .remove_credential(&mut host.state.store, command, NOW)
        .unwrap();
    assert_eq!(
        host.owner
            .finish_recovery(
                &mut host.state.store,
                &recovery.ceremony,
                &signature,
                NOW,
                &mut Seeded(904)
            )
            .unwrap_err(),
        OwnerError::StaleRevision
    );

    // A command for the wrong action cannot open a registration or remove a key.
    let (set, current) = host.owner.credential_set(&host.state.store).unwrap();
    let wrong = host
        .command(
            &write,
            &mut first,
            OwnerAction::ApproveEnrollment,
            set,
            current,
            NOW,
        )
        .unwrap();
    assert_eq!(
        host.owner
            .begin_registration(&mut host.state.store, wrong, NOW, &mut Seeded(905))
            .unwrap_err(),
        OwnerError::WrongPurpose
    );
    // A RegisterPasskey command naming an active passkey's digest at the current
    // revision still cannot remove it: the action must be RemovePasskey.
    let check = host
        .owner
        .authenticate(
            &mut host.state.store,
            Some(&session.token.expose()),
            NOW,
            &mut Seeded(906),
        )
        .unwrap();
    let remaining = host
        .owner
        .credentials(&host.state.store, &check.session)
        .unwrap()
        .into_iter()
        .find(|c| c.credential_id == first.id)
        .unwrap();
    assert!(remaining.active);
    let wrong = host
        .command(
            &write,
            &mut first,
            OwnerAction::RegisterPasskey,
            remaining.digest,
            current,
            NOW,
        )
        .unwrap();
    assert_eq!(
        host.owner
            .remove_credential(&mut host.state.store, wrong, NOW)
            .unwrap_err(),
        OwnerError::WrongPurpose
    );
    assert!(
        host.owner
            .credentials(&host.state.store, &check.session)
            .unwrap()
            .iter()
            .any(|c| c.credential_id == first.id && c.active)
    );
    assert_eq!(
        host.owner.credential_set(&host.state.store).unwrap().1,
        current
    );
}

#[test]
fn recovery_after_losing_every_passkey_uses_the_offline_owner_key() {
    let mut first = Authenticator::es256(27);
    let (mut host, first_session) = Host::with_passkey("recovery", &mut first);
    let write = host.write(&first_session, NOW).unwrap();
    let (set, revision) = host.owner.credential_set(&host.state.store).unwrap();
    let command = host
        .command(
            &write,
            &mut first,
            OwnerAction::RegisterPasskey,
            set,
            revision,
            NOW,
        )
        .unwrap();
    let options = host
        .owner
        .begin_registration(&mut host.state.store, command, NOW, &mut Seeded(1000))
        .unwrap();
    let mut second = Authenticator::eddsa(28);
    host.register_in(Some(&write), &options, &second, NOW);
    let second_session = host.sign_in(&mut second, NOW).unwrap();

    // Both passkeys are lost. Only the offline key can recover.
    let options = host.recover(NOW + 10);
    for session in [&first_session, &second_session] {
        assert_eq!(
            host.write(session, NOW + 11).unwrap_err(),
            OwnerError::NoSession
        );
    }
    assert_eq!(
        host.sign_in(&mut first, NOW + 11).unwrap_err(),
        OwnerError::RevokedCredential
    );
    assert_eq!(
        host.sign_in(&mut second, NOW + 11).unwrap_err(),
        OwnerError::RevokedCredential
    );
    assert!(options.exclude_credentials.is_empty());
    let mut replacement = Authenticator::es256(29);
    host.register(&options, &replacement, NOW + 12);
    let session = host.sign_in(&mut replacement, NOW + 13).unwrap();
    host.write(&session, NOW + 14).unwrap();
}

// ---- Sessions, CSRF and Origin ----

#[test]
fn session_cookie_is_host_only_secure_http_only_and_strict() {
    let mut device = Authenticator::es256(31);
    let (_, session) = Host::with_passkey("cookie", &mut device);
    let cookie = session.cookie(NOW + 60);
    assert_eq!(
        cookie,
        format!(
            "__Host-carrothole-owner={}; Path=/; Max-Age={}; Secure; HttpOnly; SameSite=Strict",
            session.token.expose(),
            SESSION_ABSOLUTE - 60
        )
    );
    assert!(!cookie.to_ascii_lowercase().contains("domain"));
    assert_eq!(
        cookie,
        session_cookie(&session.token, SESSION_ABSOLUTE - 60)
    );
    assert_eq!(
        clear_session_cookie(),
        "__Host-carrothole-owner=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict"
    );
}

#[test]
fn management_origin_must_match_exactly() {
    let rp = rp();
    assert_eq!(check_origin(Some(ORIGIN), &rp), Ok(()));
    assert_eq!(check_origin(None, &rp), Err(OwnerError::MissingOrigin));
    for origin in [
        "null",
        "",
        "https://carrothole.example.com/",
        "https://carrothole.example.com:443",
        "http://carrothole.example.com",
        "https://CARROTHOLE.example.com",
        "https://api.example.com",
        "https://example.com",
        "https://carrothole.example.com.evil.test",
    ] {
        assert_eq!(
            check_origin(Some(origin), &rp),
            Err(OwnerError::WrongOrigin),
            "{origin}"
        );
    }

    let mut device = Authenticator::es256(32);
    let (mut host, session) = Host::with_passkey("origin", &mut device);
    let cookie = session.token.expose();
    let csrf = session.csrf.expose();
    for origin in [None, Some("https://api.example.com")] {
        assert!(matches!(
            host.owner.authenticate_write(
                &mut host.state.store,
                Some(&cookie),
                Some(&csrf),
                origin,
                NOW,
                &mut Seeded(1100)
            ),
            Err(OwnerError::MissingOrigin | OwnerError::WrongOrigin)
        ));
    }
    host.write(&session, NOW).unwrap();
}

#[test]
fn writes_require_the_sessions_own_csrf_token() {
    let mut device = Authenticator::es256(33);
    let (mut host, session) = Host::with_passkey("csrf", &mut device);
    let other = host.sign_in(&mut device, NOW).unwrap();
    let cookie = session.token.expose();
    let other_csrf = other.csrf.expose();
    let malformed = "x".repeat(64);
    for csrf in [
        None,
        Some(other_csrf.as_str()),
        Some(malformed.as_str()),
        Some(""),
    ] {
        assert_eq!(
            host.owner
                .authenticate_write(
                    &mut host.state.store,
                    Some(&cookie),
                    csrf,
                    Some(ORIGIN),
                    NOW,
                    &mut Seeded(1200)
                )
                .unwrap_err(),
            OwnerError::Csrf
        );
    }
    host.write(&session, NOW).unwrap();
    // Reads need no CSRF token, but a missing or unknown cookie is never a session.
    for cookie in [None, Some("00".repeat(32)), Some("not-a-token".into())] {
        assert_eq!(
            host.owner
                .authenticate(
                    &mut host.state.store,
                    cookie.as_deref(),
                    NOW,
                    &mut Seeded(1201)
                )
                .unwrap_err(),
            OwnerError::NoSession
        );
    }
}

#[test]
fn sessions_rotate_idle_out_and_end_absolutely() {
    let mut device = Authenticator::es256(34);
    let (mut host, session) = Host::with_passkey("rotation", &mut device);
    let old = session.token.expose();
    let check = host
        .owner
        .authenticate(
            &mut host.state.store,
            Some(&old),
            NOW + SESSION_ROTATE - 1,
            &mut Seeded(1300),
        )
        .unwrap();
    assert!(check.rotated.is_none());
    let check = host
        .owner
        .authenticate(
            &mut host.state.store,
            Some(&old),
            NOW + SESSION_ROTATE,
            &mut Seeded(1301),
        )
        .unwrap();
    let rotated = check.rotated.unwrap().expose();
    assert_ne!(rotated, old);
    assert_eq!(
        host.owner
            .authenticate(
                &mut host.state.store,
                Some(&old),
                NOW + SESSION_ROTATE,
                &mut Seeded(1302)
            )
            .unwrap_err(),
        OwnerError::NoSession
    );
    host.owner
        .authenticate(
            &mut host.state.store,
            Some(&rotated),
            NOW + SESSION_ROTATE + 1,
            &mut Seeded(1303),
        )
        .unwrap();

    // Idle expiry.
    let idle_at = NOW + SESSION_ROTATE + 1 + SESSION_IDLE;
    assert_eq!(
        host.owner
            .authenticate(
                &mut host.state.store,
                Some(&rotated),
                idle_at,
                &mut Seeded(1304)
            )
            .unwrap_err(),
        OwnerError::NoSession
    );

    // Absolute expiry even with continuous use.
    let session = host.sign_in(&mut device, NOW).unwrap();
    let mut token = session.token.expose();
    let mut now = NOW;
    let mut entropy = Seeded(1400);
    while now + SESSION_IDLE - 1 < NOW + SESSION_ABSOLUTE {
        now += SESSION_IDLE - 1;
        match host
            .owner
            .authenticate(&mut host.state.store, Some(&token), now, &mut entropy)
        {
            Ok(check) => {
                if let Some(fresh) = check.rotated {
                    token = fresh.expose();
                }
            }
            Err(e) => {
                assert_eq!(e, OwnerError::NoSession);
                assert!(now >= NOW + SESSION_ABSOLUTE);
                return;
            }
        }
    }
    assert_eq!(
        host.owner
            .authenticate(
                &mut host.state.store,
                Some(&token),
                NOW + SESSION_ABSOLUTE,
                &mut entropy
            )
            .unwrap_err(),
        OwnerError::NoSession
    );
}

#[test]
fn a_command_ceremony_belongs_to_one_session_and_only_its_latest_challenge() {
    let mut device = Authenticator::es256(35);
    let (mut host, first) = Host::with_passkey("binding", &mut device);
    let second = host.sign_in(&mut device, NOW).unwrap();
    let first_write = host.write(&first, NOW).unwrap();
    let second_write = host.write(&second, NOW).unwrap();
    let subject = ObjectDigest([7; 32]);

    let options = host
        .owner
        .begin_command(
            &mut host.state.store,
            &first_write,
            OwnerAction::ChangeGrant,
            subject,
            1,
            NOW,
            &mut Seeded(1500),
        )
        .unwrap();
    let assertion = device.assert(&options.challenge);
    assert_eq!(
        host.owner
            .finish_command(
                &mut host.state.store,
                &second_write,
                &options.ceremony,
                &assertion,
                NOW
            )
            .unwrap_err(),
        OwnerError::UnknownCeremony
    );

    let older: RequestOptions = host
        .owner
        .begin_command(
            &mut host.state.store,
            &first_write,
            OwnerAction::ChangeGrant,
            subject,
            1,
            NOW,
            &mut Seeded(1501),
        )
        .unwrap();
    let latest = host
        .owner
        .begin_command(
            &mut host.state.store,
            &first_write,
            OwnerAction::ChangeGrant,
            subject,
            1,
            NOW,
            &mut Seeded(1502),
        )
        .unwrap();
    let assertion = device.assert(&older.challenge);
    assert_eq!(
        host.owner
            .finish_command(
                &mut host.state.store,
                &first_write,
                &older.ceremony,
                &assertion,
                NOW
            )
            .unwrap_err(),
        OwnerError::UnknownCeremony
    );
    let assertion = device.assert(&latest.challenge);
    let command = host
        .owner
        .finish_command(
            &mut host.state.store,
            &first_write,
            &latest.ceremony,
            &assertion,
            NOW,
        )
        .unwrap();
    assert_eq!(
        (
            command.action(),
            *command.subject(),
            command.expected_revision()
        ),
        (OwnerAction::ChangeGrant, subject, 1)
    );

    // Signing out ends the session and its pending command challenges.
    let pending = host
        .owner
        .begin_command(
            &mut host.state.store,
            &first_write,
            OwnerAction::ChangeGrant,
            subject,
            1,
            NOW,
            &mut Seeded(1503),
        )
        .unwrap();
    let assertion = device.assert(&pending.challenge);
    host.owner
        .sign_out(&mut host.state.store, first_write, NOW)
        .unwrap();
    assert_eq!(host.write(&first, NOW).unwrap_err(), OwnerError::NoSession);
    assert_eq!(
        host.owner
            .finish_command(
                &mut host.state.store,
                &second_write,
                &pending.ceremony,
                &assertion,
                NOW
            )
            .unwrap_err(),
        OwnerError::UnknownCeremony
    );
}

// ---- Exposure ----

#[test]
fn audit_records_and_storage_never_hold_secrets() {
    let mut device = Authenticator::es256(36);
    let (mut host, session) = Host::with_passkey("redaction", &mut device);
    let write = host.write(&session, NOW).unwrap();
    let options = host
        .owner
        .begin_command(
            &mut host.state.store,
            &write,
            OwnerAction::ApproveEnrollment,
            ObjectDigest([8; 32]),
            2,
            NOW,
            &mut Seeded(1600),
        )
        .unwrap();
    let assertion = device.assert(&options.challenge);
    host.owner
        .finish_command(
            &mut host.state.store,
            &write,
            &options.ceremony,
            &assertion,
            NOW,
        )
        .unwrap();
    let failed = host
        .owner
        .begin_sign_in(&mut host.state.store, NOW, &mut Seeded(1601))
        .unwrap();
    let mut bad = device.assert(&failed.challenge);
    bad.signature[10] ^= 1;
    let _ = host.owner.finish_sign_in(
        &mut host.state.store,
        &failed.ceremony,
        &bad,
        NOW,
        &mut Seeded(1602),
    );

    let check = host
        .owner
        .authenticate(
            &mut host.state.store,
            Some(&session.token.expose()),
            NOW,
            &mut Seeded(1603),
        )
        .unwrap();
    let records = host
        .owner
        .audit_log(&host.state.store, &check.session, 100)
        .unwrap();
    let events: Vec<&str> = records.iter().map(|r| r.event.as_str()).collect();
    for expected in [
        "owner-key-bound",
        "access-recovered",
        "credential-registered",
        "signed-in",
        "command-verified",
        "failed:bad-signature",
    ] {
        assert!(events.contains(&expected), "{expected} in {events:?}");
    }
    let secrets: Vec<Vec<u8>> = vec![
        session.token.expose().into_bytes(),
        session.csrf.expose().into_bytes(),
        options.challenge.to_vec(),
        assertion.signature.clone(),
        bad.signature.clone(),
        device.id.clone(),
        b64url(&options.challenge).into_bytes(),
    ];
    let rendered = format!("{records:?}");
    for record in &records {
        let mut fields = record.event.as_bytes().to_vec();
        fields.extend(record.action.iter().flat_map(|a| a.bytes()));
        for secret in &secrets {
            assert!(!contains(&fields, secret));
            assert!(
                !rendered.contains(&String::from_utf8_lossy(secret).to_string())
                    || secret.is_empty()
            );
        }
    }
    // Debug output of secret-bearing values is redacted.
    let debug = format!("{session:?} {options:?} {assertion:?} {failed:?}");
    for secret in [
        session.token.expose(),
        session.csrf.expose(),
        b64url(&options.challenge),
    ] {
        assert!(!debug.contains(&secret));
    }

    // The database file holds neither raw nor hex session and CSRF tokens.
    drop(host.state);
    let mut bytes = Vec::new();
    for entry in fs::read_dir(&host.state_dir).unwrap() {
        bytes.extend(fs::read(entry.unwrap().path()).unwrap());
    }
    for secret in [session.token.expose(), session.csrf.expose()] {
        assert!(!contains(&bytes, secret.as_bytes()));
        let raw: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&secret[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        assert!(!contains(&bytes, &raw));
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn audit_records_expire_after_the_retention_period() {
    let mut device = Authenticator::es256(37);
    let (mut host, _) = Host::with_passkey("retention", &mut device);
    let later = NOW + AUDIT_RETENTION + 1;
    let session = host.sign_in(&mut device, later).unwrap();
    let check = host
        .owner
        .authenticate(
            &mut host.state.store,
            Some(&session.token.expose()),
            later,
            &mut Seeded(1700),
        )
        .unwrap();
    let records = host
        .owner
        .audit_log(&host.state.store, &check.session, 100)
        .unwrap();
    assert!(records.iter().all(|r| r.at >= later - AUDIT_RETENTION));
    assert!(records.iter().any(|r| r.event == "signed-in"));
}

#[test]
fn a_version_one_database_upgrades_in_place() {
    let dir = TempDir::new("upgrade");
    let path = dir.path().join("host.sqlite3");
    let host = public(&hybrid_key(40));
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(include_str!("../src/store/v1.sql"))
            .unwrap();
        conn.pragma_update(None, "user_version", 1).unwrap();
        conn.execute(
            "INSERT INTO host_identity (singleton, public_key) VALUES (1, ?1)",
            [host.as_bytes().as_slice()],
        )
        .unwrap();
    }
    let mut store = Store::open(&path, &host, BUSY).unwrap();
    assert_eq!(store.schema_version(), Ok(8));
    let (_, outcome) =
        OwnerAuthority::bootstrap(&mut store, owner_commitment(), rp(), NOW).unwrap();
    assert_eq!(outcome, Bootstrap::Created);
}

// ---- Review fixes: audit flooding, session-bound registration, signer, guards ----

fn audit_events(state_dir: &Path) -> Vec<String> {
    let conn = rusqlite::Connection::open(state_dir.join("host.sqlite3")).unwrap();
    let mut statement = conn
        .prepare("SELECT event FROM owner_audit ORDER BY seq")
        .unwrap();
    statement
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[test]
fn audit_failures_cannot_erase_success_history() {
    let mut device = Authenticator::es256(41);
    let (host, _) = Host::with_passkey("audit-flood", &mut device);
    let Host {
        _dir,
        state_dir,
        mut state,
        owner,
        ..
    } = host;

    // Unknown and expired ceremonies need no authentication: they are counted in
    // memory and never written to the audit log.
    let before = {
        drop(state);
        let events = audit_events(&state_dir);
        state = open_host_state(&state_dir, &mut Constant(7), BUSY).unwrap();
        events
    };
    let (owner, outcome) = {
        drop(owner);
        OwnerAuthority::bootstrap(&mut state.store, owner_commitment(), rp(), NOW).unwrap()
    };
    assert_eq!(outcome, Bootstrap::Unchanged);
    for i in 0..300u32 {
        let unknown = CeremonyId::parse(&format!("cer_{i:032x}")).unwrap();
        assert_eq!(
            owner
                .finish_key_command(&mut state.store, &unknown, &bad_proof(), NOW)
                .unwrap_err(),
            OwnerError::UnknownCeremony
        );
    }
    let expired = owner
        .begin_sign_in(&mut state.store, NOW, &mut Seeded(4000))
        .unwrap();
    let assertion = device.assert(&expired.challenge);
    assert_eq!(
        owner
            .finish_sign_in(
                &mut state.store,
                &expired.ceremony,
                &assertion,
                NOW + CHALLENGE_LIFETIME,
                &mut Seeded(4001)
            )
            .unwrap_err(),
        OwnerError::UnknownCeremony
    );
    assert_eq!(owner.unknown_ceremonies(), 301);
    drop(state);
    assert_eq!(audit_events(&state_dir), before);
    for expected in [
        "owner-key-bound",
        "access-recovered",
        "credential-registered",
        "signed-in",
    ] {
        assert!(before.iter().any(|e| e == expected), "{expected}");
    }

    // Fill the failure budget, then fail once more: only failures are pruned.
    {
        let mut conn = rusqlite::Connection::open(state_dir.join("host.sqlite3")).unwrap();
        let tx = conn.transaction().unwrap();
        for _ in 0..MAX_AUDIT_FAILURES {
            tx.execute(
                "INSERT INTO owner_audit (at, event) VALUES (?1, 'failed:bad-proof')",
                [NOW as i64],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    let mut state = open_host_state(&state_dir, &mut Constant(7), BUSY).unwrap();
    let (owner, _) =
        OwnerAuthority::bootstrap(&mut state.store, owner_commitment(), rp(), NOW).unwrap();
    let options = owner
        .begin_sign_in(&mut state.store, NOW + 1, &mut Seeded(4002))
        .unwrap();
    let mut bad = device.assert(&options.challenge);
    bad.signature[8] ^= 1;
    assert_eq!(
        owner
            .finish_sign_in(
                &mut state.store,
                &options.ceremony,
                &bad,
                NOW + 1,
                &mut Seeded(4003)
            )
            .unwrap_err(),
        OwnerError::BadSignature
    );
    drop(state);
    let after = audit_events(&state_dir);
    let failures = after.iter().filter(|e| e.starts_with("failed:")).count();
    assert_eq!(failures as i64, MAX_AUDIT_FAILURES);
    assert_eq!(
        after.last().map(String::as_str),
        Some("failed:bad-signature")
    );
    let successes: Vec<&String> = after.iter().filter(|e| !e.starts_with("failed:")).collect();
    let earlier: Vec<&String> = before
        .iter()
        .filter(|e| !e.starts_with("failed:"))
        .collect();
    assert_eq!(successes, earlier);
}

#[test]
fn registration_ceremony_is_bound_to_the_commands_session() {
    let mut device = Authenticator::es256(42);
    let (mut host, first) = Host::with_passkey("register-session", &mut device);
    let second = host.sign_in(&mut device, NOW).unwrap();
    let write = host.write(&first, NOW).unwrap();
    let other = host.write(&second, NOW).unwrap();

    let open = |host: &mut Host, device: &mut Authenticator, seed: u32| {
        let (set, revision) = host.owner.credential_set(&host.state.store).unwrap();
        let command = host
            .command(
                &write,
                device,
                OwnerAction::RegisterPasskey,
                set,
                revision,
                NOW,
            )
            .unwrap();
        host.owner
            .begin_registration(&mut host.state.store, command, NOW, &mut Seeded(seed))
            .unwrap()
    };
    let new = Authenticator::eddsa(43);
    for (seed, session) in [(4100, Some(&other)), (4101, None)] {
        let options = open(&mut host, &mut device, seed);
        let attestation = new.register(&options);
        assert_eq!(
            host.owner
                .finish_registration(
                    &mut host.state.store,
                    session,
                    &options.ceremony,
                    &attestation,
                    NOW
                )
                .unwrap_err(),
            OwnerError::UnknownCeremony
        );
    }
    let options = open(&mut host, &mut device, 4102);
    host.register_in(Some(&write), &options, &new, NOW);

    // A command whose session has ended cannot open a registration.
    let (set, revision) = host.owner.credential_set(&host.state.store).unwrap();
    let command = host
        .command(
            &other,
            &mut device,
            OwnerAction::RegisterPasskey,
            set,
            revision,
            NOW,
        )
        .unwrap();
    host.owner
        .sign_out(&mut host.state.store, other, NOW)
        .unwrap();
    assert_eq!(
        host.owner
            .begin_registration(&mut host.state.store, command, NOW, &mut Seeded(4103))
            .unwrap_err(),
        OwnerError::NoSession
    );

    // An owner key command opens an unbound registration.
    let (set, revision) = host.owner.credential_set(&host.state.store).unwrap();
    let request = host
        .owner
        .begin_key_command(
            &mut host.state.store,
            OwnerAction::RegisterPasskey,
            set,
            revision,
            NOW,
            &mut Seeded(4104),
        )
        .unwrap();
    let signature = host.sign(&request);
    let command = host
        .owner
        .finish_key_command(&mut host.state.store, &request.ceremony, &signature, NOW)
        .unwrap();
    let options = host
        .owner
        .begin_registration(&mut host.state.store, command, NOW, &mut Seeded(4105))
        .unwrap();
    let attestation = Authenticator::eddsa(44).register(&options);
    assert_eq!(
        host.owner
            .finish_registration(
                &mut host.state.store,
                Some(&write),
                &options.ceremony,
                &attestation,
                NOW
            )
            .unwrap_err(),
        OwnerError::UnknownCeremony
    );
}

#[test]
fn verified_commands_name_their_signer_for_a_later_recheck() {
    let mut device = Authenticator::es256(45);
    let (mut host, session) = Host::with_passkey("signer", &mut device);
    let write = host.write(&session, NOW).unwrap();
    let check = host
        .owner
        .authenticate(
            &mut host.state.store,
            Some(&session.token.expose()),
            NOW,
            &mut Seeded(4200),
        )
        .unwrap();
    let digest = host
        .owner
        .credentials(&host.state.store, &check.session)
        .unwrap()[0]
        .digest;
    let passkey = host
        .command(
            &write,
            &mut device,
            OwnerAction::ApproveEnrollment,
            ObjectDigest([4; 32]),
            0,
            NOW,
        )
        .unwrap();
    assert_eq!(passkey.signer(), CommandSigner::Passkey(digest));
    let request = host
        .owner
        .begin_key_command(
            &mut host.state.store,
            OwnerAction::ApproveEnrollment,
            ObjectDigest([4; 32]),
            0,
            NOW,
            &mut Seeded(4201),
        )
        .unwrap();
    let signature = host.sign(&request);
    let key = host
        .owner
        .finish_key_command(&mut host.state.store, &request.ceremony, &signature, NOW)
        .unwrap();
    assert_eq!(key.signer(), CommandSigner::OwnerKey);

    let active = |host: &mut Host, command: &VerifiedOwnerCommand| {
        host.state
            .store
            .transaction(|tx| command.signer_is_active(tx))
            .unwrap()
    };
    assert!(active(&mut host, &passkey));
    assert!(active(&mut host, &key));
    // Recovery revokes the passkey after the command was verified.
    host.recover(NOW + 1);
    assert!(!active(&mut host, &passkey));
    assert!(active(&mut host, &key));
}

#[test]
fn authenticator_data_with_trailing_bytes_is_rejected() {
    let mut device = Authenticator::es256(46);
    let (mut host, _) = Host::with_passkey("trailing", &mut device);
    for (i, (flags, tail)) in [
        (UP | UV, vec![0]),
        (UP | UV | ED, [cbor_map(&[]), vec![0]].concat()),
    ]
    .into_iter()
    .enumerate()
    {
        let options = host
            .owner
            .begin_sign_in(&mut host.state.store, NOW, &mut Seeded(4300 + i as u32))
            .unwrap();
        let mut assertion = device.assert_shaped(
            &options.challenge,
            Shape {
                flags,
                ..Shape::default()
            },
        );
        assertion.authenticator_data.extend_from_slice(&tail);
        let mut signed = assertion.authenticator_data.clone();
        signed.extend_from_slice(&Sha256::digest(&assertion.client_data_json));
        assertion.signature = device.sign(&signed);
        assert_eq!(
            host.owner
                .finish_sign_in(
                    &mut host.state.store,
                    &options.ceremony,
                    &assertion,
                    NOW,
                    &mut Seeded(4310)
                )
                .unwrap_err(),
            OwnerError::Malformed,
            "case {i}"
        );
    }
}

#[test]
fn cose_key_curve_must_match_the_algorithm() {
    let mut host = Host::new("cose-curve");
    let es256 = Authenticator::es256(47);
    let Key::Es256(signing) = &es256.key else {
        unreachable!()
    };
    let point = signing.verifying_key().to_sec1_point(false);
    let bytes = point.as_bytes();
    let eddsa = Authenticator::eddsa(48);
    let Key::Ed25519(ed) = &eddsa.key else {
        unreachable!()
    };
    let cases = [
        // EC2 / ES256 on P-384's curve identifier, with valid P-256 coordinates.
        (
            &es256,
            cbor_map(&[
                (cbor_int(1), cbor_int(2)),
                (cbor_int(3), cbor_int(-7)),
                (cbor_int(-1), cbor_int(2)),
                (cbor_int(-2), cbor_bytes(&bytes[1..33])),
                (cbor_int(-3), cbor_bytes(&bytes[33..65])),
            ]),
        ),
        // OKP / EdDSA on X25519's curve identifier.
        (
            &eddsa,
            cbor_map(&[
                (cbor_int(1), cbor_int(1)),
                (cbor_int(3), cbor_int(-8)),
                (cbor_int(-1), cbor_int(4)),
                (cbor_int(-2), cbor_bytes(ed.verifying_key().as_bytes())),
            ]),
        ),
    ];
    for (i, (device, cose)) in cases.into_iter().enumerate() {
        let options = host.recover(NOW + i as u64);
        let attestation = device.register_cose(&options, &cose);
        assert_eq!(
            host.owner
                .finish_registration(
                    &mut host.state.store,
                    None,
                    &options.ceremony,
                    &attestation,
                    NOW + i as u64
                )
                .unwrap_err(),
            OwnerError::UnsupportedAlgorithm,
            "case {i}"
        );
    }
    // The well-formed key is accepted through the same path.
    let options = host.recover(NOW + 5);
    let attestation = es256.register_cose(&options, &es256.cose_key());
    host.owner
        .finish_registration(
            &mut host.state.store,
            None,
            &options.ceremony,
            &attestation,
            NOW + 5,
        )
        .unwrap();
}

#[test]
fn client_data_json_must_end_after_its_members() {
    let mut device = Authenticator::es256(49);
    let (mut host, _) = Host::with_passkey("client-data-tail", &mut device);
    for (i, (suffix, expected)) in [
        ("junk", Err(OwnerError::Malformed)),
        (r#","crossOrigin":false}{"#, Err(OwnerError::Malformed)),
        (r#""extra":1"#, Err(OwnerError::Malformed)),
        (r#","crossOrigin":false,"other":1"#, Ok(())),
    ]
    .into_iter()
    .enumerate()
    {
        let options = host
            .owner
            .begin_sign_in(&mut host.state.store, NOW, &mut Seeded(4400 + i as u32))
            .unwrap();
        let assertion = device.assert_shaped(
            &options.challenge,
            Shape {
                suffix,
                ..Shape::default()
            },
        );
        let result = host
            .owner
            .finish_sign_in(
                &mut host.state.store,
                &options.ceremony,
                &assertion,
                NOW,
                &mut Seeded(4410 + i as u32),
            )
            .map(|_| ());
        assert_eq!(result, expected, "case {i}");
    }
}

#[test]
fn schema_keeps_counters_monotonic_and_revocation_terminal() {
    let mut device = Authenticator::es256(50);
    let (mut host, _) = Host::with_passkey("schema-triggers", &mut device);
    // with_passkey signed in once, so the counter is 1. Recovery revokes the key.
    let mut replacement = Authenticator::eddsa(51);
    let options = host.recover(NOW + 1);
    host.register(&options, &replacement, NOW + 1);
    host.sign_in(&mut replacement, NOW + 2).unwrap();
    let Host {
        state, state_dir, ..
    } = host;
    drop(state);
    let conn = rusqlite::Connection::open(state_dir.join("host.sqlite3")).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT sign_count FROM owner_credentials WHERE id = ?1",
            [&device.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
    let lowered = conn.execute(
        "UPDATE owner_credentials SET sign_count = 0 WHERE id = ?1",
        [&device.id],
    );
    assert!(
        lowered
            .unwrap_err()
            .to_string()
            .contains("signature counter must not decrease")
    );
    let reactivated = conn.execute(
        "UPDATE owner_credentials SET status = 'active', revoked_at = NULL WHERE id = ?1",
        [&device.id],
    );
    assert!(
        reactivated
            .unwrap_err()
            .to_string()
            .contains("credential revocation is terminal")
    );
    let status: String = conn
        .query_row(
            "SELECT status FROM owner_credentials WHERE id = ?1",
            [&device.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(status, "revoked");
}

mod dashboard {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::{Value, json};
    use std::{
        net::SocketAddr,
        time::{SystemTime, UNIX_EPOCH},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::timeout,
    };

    struct Browser {
        addr: SocketAddr,
        cookie: String,
        csrf: String,
    }

    impl Browser {
        async fn send(
            &self,
            method: &str,
            path: &str,
            payload: Option<&Value>,
        ) -> (u16, String, Value) {
            timeout(Duration::from_secs(5), async {
                let mut attempts = 0;
                loop {
                    let mut stream = loop {
                        if let Ok(stream) = TcpStream::connect(self.addr).await {
                            break stream;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    };
                    let body = payload.map(Value::to_string).unwrap_or_default();
                    let mut req = format!(
                        "{method} /api/v1/owner/{path} HTTP/1.1\r\nHost: {RP_ID}\r\nOrigin: {ORIGIN}\r\n"
                    );
                    if !self.cookie.is_empty() {
                        req.push_str(&format!(
                            "Cookie: {}\r\nX-Carrothole-CSRF: {}\r\n",
                            self.cookie, self.csrf
                        ));
                    }
                    if method != "GET" {
                        req.push_str(&format!(
                            "Content-Type: application/json\r\nContent-Length: {}\r\n",
                            body.len()
                        ));
                    }
                    stream
                        .write_all(format!("{req}\r\n{body}").as_bytes())
                        .await
                        .unwrap();
                    let mut raw = String::new();
                    stream.read_to_string(&mut raw).await.unwrap();
                    let (headers, body) = raw.split_once("\r\n\r\n").unwrap();
                    let status: u16 = headers[9..12].parse().unwrap();
                    let parsed = if body.is_empty() {
                        Value::Null
                    } else {
                        serde_json::from_str(body).unwrap()
                    };
                    if method == "GET"
                        && status == 503
                        && parsed["error"]["code"] == "busy"
                        && attempts < 3
                    {
                        attempts += 1;
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                    return (status, headers.to_owned(), parsed);
                }
            })
            .await
            .unwrap()
        }
    }

    fn sign(auth: &mut Authenticator, options: &Value) -> Value {
        let challenge = URL_SAFE_NO_PAD
            .decode(options["challenge"].as_str().unwrap())
            .unwrap();
        let a = auth.assert(&challenge.try_into().unwrap());
        json!({"ceremony":options["ceremony"],"assertion":{
            "credentialId":b64url(&a.credential_id),"clientDataJSON":b64url(&a.client_data_json),
            "authenticatorData":b64url(&a.authenticator_data),"signature":b64url(&a.signature),
            "userHandle":a.user_handle.as_ref().map(|b|b64url(b))
        }})
    }

    #[tokio::test]
    async fn first_passkey_requires_offline_signature_and_cannot_replace_an_owner() {
        use carrothole::client::bootstrap;
        let temp = TempDir::new("first-passkey");
        let owner_dir = temp.path().join("operator");
        let public_hex = bootstrap::initialize(&owner_dir).unwrap();
        assert_eq!(bootstrap::initialize(&owner_dir).unwrap(), public_hex);
        let bytes: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&public_hex[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let server = tokio::spawn(carrothole::api::server::run(
            carrothole::config::HostConfig {
                trusted_http_zone: None,
                integrated: None,
                provision_public_key: None,
                websocket_hosts: Default::default(),
                public_http: false,
                quic: None,
                domain: "example.com".into(),
                state_dir: temp.path().join("server"),
                management_listen: addr,
                application_listen: "127.0.0.1:0".parse().unwrap(),
                owner_public_key: OwnerKeyCommitment::from_slice(&bytes).unwrap(),
            },
        ));
        let browser = Browser {
            addr,
            cookie: String::new(),
            csrf: String::new(),
        };
        let (status, _, challenge) = browser.send("POST", "passkeys/challenges", None).await;
        assert_eq!(status, 200);
        assert_eq!(challenge["hostKey"].as_str().unwrap().len(), 64);
        assert!(challenge.to_string().len() < 512);
        let bad = json!({"ceremony":challenge["ceremony"],"signature":bad_proof().encode()});
        assert_eq!(
            browser.send("POST", "passkeys/options", Some(&bad)).await.0,
            401
        );
        let (status, _, challenge) = browser.send("POST", "passkeys/challenges", None).await;
        assert_eq!(status, 200);
        let mut tampered = challenge.clone();
        tampered["subject"] = json!("00".repeat(32));
        assert!(bootstrap::authorize(&owner_dir, &tampered.to_string(), |_| true).is_err());
        assert!(bootstrap::authorize(&owner_dir, &challenge.to_string(), |_| false).is_err());
        let signature =
            bootstrap::authorize(&owner_dir, &challenge.to_string(), |fp| !fp.is_empty()).unwrap();
        let signed = json!({"ceremony":challenge["ceremony"],"signature":signature});
        let (status, _, options) = browser
            .send("POST", "passkeys/options", Some(&signed))
            .await;
        assert_eq!(status, 200);
        assert_eq!(
            browser
                .send("POST", "passkeys/options", Some(&signed))
                .await
                .0,
            401
        );
        let mut auth = Authenticator::es256(19);
        let nonce = URL_SAFE_NO_PAD
            .decode(options["challenge"].as_str().unwrap())
            .unwrap();
        let a = auth.register_shaped(
            &nonce.try_into().unwrap(),
            Shape {
                kind: "webauthn.create",
                flags: UP | UV | AT,
                ..Shape::default()
            },
        );
        let input = json!({"ceremony":options["ceremony"],"credentialId":b64url(&a.credential_id),"clientDataJSON":b64url(&a.client_data_json),"attestationObject":b64url(&a.attestation_object)});
        assert_eq!(
            browser
                .send("POST", "passkeys/finish", Some(&input))
                .await
                .0,
            204
        );
        assert_eq!(
            browser.send("POST", "passkeys/challenges", None).await.0,
            409
        );
        let (_, _, options) = browser.send("POST", "sign-in/challenges", None).await;
        let proof = sign(&mut auth, &options);
        assert_eq!(
            browser.send("POST", "sign-in/finish", Some(&proof)).await.0,
            204
        );
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn passkey_dashboard_requires_session_csrf_and_fresh_device_proof() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut host = Host::new("dashboard");
        let mut auth = Authenticator::es256(17);
        let options = host.recover(now);
        host.register(&options, &auth, now);
        let device = hybrid_key(12);
        let key = public(&device);
        let sig = device.sign(&enrollment_request_message(
            &host.host_key(),
            &key,
            "test",
            now,
        ));
        let req = VerifiedEnrollmentRequest::verify(
            &host.host_key(),
            key.as_bytes(),
            "test",
            now,
            &sig,
            now,
        )
        .unwrap();
        let view = host
            .state
            .store
            .request_enrollment(&req, now, &mut host.ids)
            .unwrap();
        let id = view.id.to_string();
        drop(host.state);
        let subject = ObjectDigest::enrollment(&view)
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let server = tokio::spawn(carrothole::api::server::run(
            carrothole::config::HostConfig {
                trusted_http_zone: Some("dev.example.com".into()),
                integrated: None,
                provision_public_key: None,
                websocket_hosts: Default::default(),
                public_http: false,
                quic: None,
                domain: "example.com".into(),
                state_dir: host.state_dir.clone(),
                management_listen: addr,
                application_listen: "127.0.0.1:0".parse().unwrap(),
                owner_public_key: owner_commitment(),
            },
        ));
        let mut browser = Browser {
            addr,
            cookie: String::new(),
            csrf: String::new(),
        };
        assert_eq!(browser.send("GET", "enrollments", None).await.0, 401);
        let (status, _, options) = browser.send("POST", "sign-in/challenges", None).await;
        assert_eq!(status, 200);
        let proof = sign(&mut auth, &options);
        let (status, headers, _) = browser.send("POST", "sign-in/finish", Some(&proof)).await;
        assert_eq!(status, 204);
        let header = |prefix: &str| {
            headers
                .lines()
                .find_map(|line| line.strip_prefix(prefix))
                .unwrap()
                .to_owned()
        };
        browser.cookie = header("set-cookie: ").split(';').next().unwrap().to_owned();
        let csrf = header("x-carrothole-csrf: ");
        let companion = header("set-cookie: __Host-carrothole-resume=");
        assert!(companion.ends_with("Secure; HttpOnly; SameSite=Strict"));
        assert_eq!(companion.split(';').next().unwrap(), csrf);
        assert_eq!(browser.send("POST", "sign-in/resume", None).await.0, 401);
        let cookie = browser.cookie.clone();
        browser.cookie = format!("{cookie}; __Host-carrothole-resume={}", "0".repeat(64));
        assert_eq!(browser.send("POST", "sign-in/resume", None).await.0, 403);
        browser.cookie =
            format!("{cookie}; __Host-carrothole-resume={csrf}; __Host-carrothole-resume={csrf}");
        assert_eq!(browser.send("POST", "sign-in/resume", None).await.0, 401);
        browser.cookie = format!("{cookie}; __Host-carrothole-resume={csrf}");
        assert_eq!(
            browser
                .send("POST", "sign-in/resume", Some(&json!({})))
                .await
                .0,
            400
        );
        let (code, restored, _) = browser.send("POST", "sign-in/resume", None).await;
        assert_eq!(code, 204);
        assert!(
            restored
                .lines()
                .any(|line| line == format!("x-carrothole-csrf: {csrf}"))
        );
        assert!(restored.contains("cache-control: no-store"));
        assert_eq!(browser.send("DELETE", "session", None).await.0, 403);
        let (code, _, overview) = browser.send("GET", "overview", None).await;
        assert_eq!(code, 200);
        assert_eq!(overview["reservations"], json!([]));
        assert!(
            overview["events"]
                .as_array()
                .is_some_and(|events| !events.is_empty())
        );
        assert!(!overview.to_string().contains(&csrf));
        let (status, _, page) = browser.send("GET", "enrollments?limit=100", None).await;
        assert_eq!(status, 200);
        assert_eq!(page["suggestions"]["trustedHttpZone"], "dev.example.com");
        assert_eq!(page["items"][0]["id"], id);
        assert_eq!(page["items"][0]["status"], "pending");
        let mut command = json!({"verifier":"passkey","subject":subject,"action":"enrollment.approve","expectedRevision":0});
        browser.csrf = "invalid".into();
        assert_eq!(
            browser
                .send("POST", "commands/challenges", Some(&command))
                .await
                .0,
            403
        );
        browser.csrf = csrf.clone();
        {
            let (verb, revision, status) = ("approve", 0, "active");
            command["action"] = json!(format!("enrollment.{verb}"));
            command["expectedRevision"] = json!(revision);
            let (code, _, challenge) = browser
                .send("POST", "commands/challenges", Some(&command))
                .await;
            assert_eq!(code, 200);
            let mut proof = sign(&mut auth, &challenge["options"]);
            proof
                .as_object_mut()
                .unwrap()
                .extend(command.as_object().unwrap().clone());
            let path = format!("enrollments/{id}/{verb}");
            let (code, _, result) = browser.send("POST", &path, Some(&proof)).await;
            assert_eq!(code, 200);
            assert_eq!(result["revision"], revision + 1);
            assert_ne!(browser.send("POST", &path, Some(&proof)).await.0, 200);
            let (_, _, device) = browser
                .send("GET", &format!("enrollments/{id}"), None)
                .await;
            assert_eq!(device["status"], status);
        }
        let grant = GrantSpec {
            scope: GrantScope::Http(Hostname::parse("app.example.com").unwrap()),
            consent: Consent::Confirm,
            private_network: false,
            persistent: false,
            max_lifetime: 3600,
            quota: 4,
            expires_at: now + 86_400,
        };
        let grant_subject = grant.creation_digest(&view.id);
        let grant_subject_hex = grant_subject
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let start = json!({"verifier":"passkey","subject":grant_subject_hex,"action":"grant.change","expectedRevision":1});
        let (code, _, challenge) = browser
            .send("POST", "commands/challenges", Some(&start))
            .await;
        assert_eq!(code, 200);
        let mut authorization = sign(&mut auth, &challenge["options"]);
        authorization["verifier"] = json!("passkey");
        authorization["action"] = json!("grant.change");
        authorization["subject"] = json!(grant_subject_hex);
        authorization["expectedRevision"] = json!(1);
        let grant_input = json!({
            "scope":{"protocol":"http","hostname":"app.example.com"},
            "consent":"confirm","privateNetwork":false,"persistent":false,
            "maxLifetimeSeconds":3600,"quota":4,"expiresAt":now+86_400,
            "authorization":authorization
        });
        browser.csrf = "invalid".into();
        assert_eq!(
            browser
                .send(
                    "POST",
                    &format!("enrollments/{id}/grants"),
                    Some(&grant_input)
                )
                .await
                .0,
            403
        );
        browser.csrf = csrf.clone();
        let mut ambiguous = grant_input.clone();
        ambiguous["scope"]["ports"] = Value::Null;
        assert_eq!(
            browser
                .send(
                    "POST",
                    &format!("enrollments/{id}/grants"),
                    Some(&ambiguous)
                )
                .await
                .0,
            400
        );
        let mut substituted = grant_input.clone();
        substituted["scope"]["hostname"] = json!("evil.example.com");
        assert_eq!(
            browser
                .send(
                    "POST",
                    &format!("enrollments/{id}/grants"),
                    Some(&substituted)
                )
                .await
                .0,
            403
        );
        let (code, _, created) = browser
            .send(
                "POST",
                &format!("enrollments/{id}/grants"),
                Some(&grant_input),
            )
            .await;
        assert_eq!(code, 201);
        assert_eq!(created["enrollmentId"], id);
        assert_eq!(created["revision"], 2);
        assert_eq!(created["scope"]["hostname"], "app.example.com");
        let stale_start = json!({"verifier":"passkey","subject":grant_subject_hex,"action":"grant.change","expectedRevision":1});
        let (code, _, stale_challenge) = browser
            .send("POST", "commands/challenges", Some(&stale_start))
            .await;
        assert_eq!(code, 200);
        let mut stale_authorization = sign(&mut auth, &stale_challenge["options"]);
        stale_authorization["verifier"] = json!("passkey");
        stale_authorization["action"] = json!("grant.change");
        stale_authorization["subject"] = json!(grant_subject_hex);
        stale_authorization["expectedRevision"] = json!(1);
        let mut stale_input = grant_input.clone();
        stale_input["authorization"] = stale_authorization;
        assert_eq!(
            browser
                .send(
                    "POST",
                    &format!("enrollments/{id}/grants"),
                    Some(&stale_input)
                )
                .await
                .0,
            409
        );
        assert_eq!(
            browser
                .send(
                    "POST",
                    &format!("enrollments/{id}/grants"),
                    Some(&grant_input)
                )
                .await
                .0,
            401
        );
        let list = format!("enrollments/{id}/grants");
        let (code, _, grants) = browser.send("GET", &list, None).await;
        assert_eq!(code, 200);
        assert_eq!(grants, json!([created]));
        let revoke = json!({"verifier":"passkey","subject":created["digest"],"action":"grant.change","expectedRevision":2});
        let (code, _, challenge) = browser
            .send("POST", "commands/challenges", Some(&revoke))
            .await;
        assert_eq!(code, 200);
        let mut proof = sign(&mut auth, &challenge["options"]);
        proof
            .as_object_mut()
            .unwrap()
            .extend(revoke.as_object().unwrap().clone());
        let target = format!("grants/{}/revoke", created["id"].as_str().unwrap());
        let (code, _, revoked) = browser.send("POST", &target, Some(&proof)).await;
        assert_eq!(code, 200);
        assert_eq!(revoked["status"], "revoked");
        assert_eq!(browser.send("GET", &list, None).await.2, json!([]));
        assert_ne!(browser.send("POST", &target, Some(&proof)).await.0, 200);
        let second_grant = GrantSpec {
            scope: GrantScope::Http(Hostname::parse("second.example.com").unwrap()),
            ..grant.clone()
        };
        let extension = carrothole::policy::access_extension_digest(
            ObjectDigest::enrollment(&view),
            &view.id,
            &[grant, second_grant],
        );
        let extension_subject = extension
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let start = json!({"verifier":"passkey","subject":extension_subject,
            "action":"enrollment.approve","expectedRevision":3});
        let mut invalid_start = start.clone();
        invalid_start["extendAccess"] = json!(true);
        assert_eq!(
            browser
                .send("POST", "commands/challenges", Some(&invalid_start))
                .await
                .0,
            400
        );
        let mut first = grant_input;
        first.as_object_mut().unwrap().remove("authorization");
        let mut second = first.clone();
        second["scope"]["hostname"] = json!("second.example.com");
        let path = format!("enrollments/{id}/approve");
        for (extend_access, expected) in [(false, 403), (true, 200)] {
            let (code, _, challenge) = browser
                .send("POST", "commands/challenges", Some(&start))
                .await;
            assert_eq!(code, 200);
            let mut proof = sign(&mut auth, &challenge["options"]);
            proof
                .as_object_mut()
                .unwrap()
                .extend(start.as_object().unwrap().clone());
            if extend_access {
                let mut empty = proof.clone();
                empty["extendAccess"] = json!(true);
                assert_eq!(browser.send("POST", &path, Some(&empty)).await.0, 400);
                proof["extendAccess"] = json!(true);
            }
            proof["initialGrants"] = json!([first, second]);
            let (code, _, result) = browser.send("POST", &path, Some(&proof)).await;
            assert_eq!(code, expected);
            if extend_access {
                assert_eq!(result["revision"], 5);
                assert_ne!(browser.send("POST", &path, Some(&proof)).await.0, 200);
            } else {
                assert_eq!(browser.send("GET", &list, None).await.2, json!([]));
            }
        }
        let (_, _, grants) = browser.send("GET", &list, None).await;
        assert_eq!(grants.as_array().unwrap().len(), 2);

        let trusted_http = carrothole::policy::TrustedHttpSpec {
            zone: Hostname::parse("dev.example.com").unwrap(),
            max_lifetime: 1_800,
            quota: 4,
            expires_at: now + 86_400,
        };
        let base = carrothole::policy::access_extension_digest(
            ObjectDigest::enrollment(&view),
            &view.id,
            &[],
        );
        let trusted_subject =
            carrothole::policy::trusted_http_approval_digest(base, &view.id, &trusted_http, true);
        let subject: String = trusted_subject
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let start = json!({"verifier":"passkey","subject":subject,
            "action":"enrollment.approve","expectedRevision":5});
        for (quota, expected) in [(3, 403), (4, 200)] {
            let (code, _, challenge) = browser
                .send("POST", "commands/challenges", Some(&start))
                .await;
            assert_eq!(code, 200);
            let mut proof = sign(&mut auth, &challenge["options"]);
            proof
                .as_object_mut()
                .unwrap()
                .extend(start.as_object().unwrap().clone());
            proof["extendAccess"] = json!(true);
            proof["trustedHttp"] = json!({
                "zone":"dev.example.com", "maxLifetimeSeconds":1_800,
                "quota":quota, "expiresAt":now + 86_400,
            });
            let mut with_private = proof.clone();
            with_private["trustedHttp"]["privateNetwork"] = json!(true);
            assert_eq!(
                browser.send("POST", &path, Some(&with_private)).await.0,
                400
            );
            let (code, _, result) = browser.send("POST", &path, Some(&proof)).await;
            assert_eq!(code, expected);
            if code == 200 {
                assert_eq!(result["revision"], 6);
                assert_ne!(browser.send("POST", &path, Some(&proof)).await.0, 200);
            }
        }
        let (_, _, grants) = browser.send("GET", &list, None).await;
        let grants = grants.as_array().unwrap();
        assert_eq!(grants.len(), 3);
        let trusted = grants
            .iter()
            .find(|grant| grant["scope"]["protocol"] == "http-dynamic")
            .unwrap();
        assert_eq!(
            trusted["scope"],
            json!({"protocol":"http-dynamic","zone":"dev.example.com"})
        );
        assert_eq!(trusted["privateNetwork"], false);
        assert_eq!(trusted["persistent"], false);

        command["action"] = json!("enrollment.revoke");
        command["expectedRevision"] = json!(6);
        let (code, _, challenge) = browser
            .send("POST", "commands/challenges", Some(&command))
            .await;
        assert_eq!(code, 200);
        let mut proof = sign(&mut auth, &challenge["options"]);
        proof
            .as_object_mut()
            .unwrap()
            .extend(command.as_object().unwrap().clone());
        let (code, _, result) = browser
            .send("POST", &format!("enrollments/{id}/revoke"), Some(&proof))
            .await;
        assert_eq!(code, 200);
        assert_eq!(result["revision"], 7);
        assert_ne!(
            browser
                .send("POST", &format!("enrollments/{id}/revoke"), Some(&proof))
                .await
                .0,
            200
        );
        let (_, _, device) = browser
            .send("GET", &format!("enrollments/{id}"), None)
            .await;
        assert_eq!(device["status"], "revoked");
        let (code, headers, _) = browser.send("DELETE", "session", None).await;
        assert_eq!(code, 204);
        assert_eq!(headers.matches("Max-Age=0").count(), 2);
        assert_eq!(browser.send("POST", "sign-in/resume", None).await.0, 401);
        assert_eq!(browser.send("GET", "enrollments", None).await.0, 401);
        server.abort();
        let _ = server.await;
        let reopened = open_host_state(&host.state_dir, &mut Constant(7), BUSY).unwrap();
        assert!(
            !reopened
                .store
                .policy_work()
                .unwrap()
                .iter()
                .any(|work| work.kind == carrothole::policy::WorkKind::Disconnect)
        );
    }

    #[tokio::test]
    async fn route_request_dashboard_is_enrollment_scoped_and_decisions_need_fresh_proofs() {
        use carrothole::policy::{
            Destination, GrantScope, GrantSpec, Hostname, OperationId, PortRange, PublicRequest,
            Reserved, RouteSpec,
        };

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut host = Host::new("route-dashboard");
        let mut auth = Authenticator::es256(22);
        let options = host.recover(now);
        host.register(&options, &auth, now);
        let host_key = host.host_key();
        let device_key = hybrid_key(23);
        let device_public = public(&device_key);
        let message = enrollment_request_message(&host_key, &device_public, "route-device", now);
        let signed = VerifiedEnrollmentRequest::verify(
            &host_key,
            device_public.as_bytes(),
            "route-device",
            now,
            &device_key.sign(&message),
            now,
        )
        .unwrap();
        let mut entropy = Seeded(300);
        let enrollment_view = host
            .state
            .store
            .request_enrollment(&signed, now, &mut entropy)
            .unwrap();
        let enrollment = enrollment_view.id;

        let proof = host
            .owner
            .begin_key_command(
                &mut host.state.store,
                OwnerAction::ApproveEnrollment,
                ObjectDigest::enrollment(&enrollment_view),
                0,
                now,
                &mut host.ids,
            )
            .unwrap();
        let signature = proof_from(&owner_key(), &proof.message(&host_key));
        let verified = host
            .owner
            .finish_key_command(&mut host.state.store, &proof.ceremony, &signature, now)
            .unwrap();
        host.state
            .store
            .approve_device(verified, &enrollment, now)
            .unwrap();

        let grant = GrantSpec {
            scope: GrantScope::Tcp(PortRange::new(3100, 3101).unwrap()),
            consent: Consent::Confirm,
            private_network: false,
            persistent: false,
            max_lifetime: 3600,
            quota: 4,
            expires_at: now + 86_400,
        };
        let proof = host
            .owner
            .begin_key_command(
                &mut host.state.store,
                OwnerAction::ChangeGrant,
                grant.creation_digest(&enrollment),
                1,
                now,
                &mut host.ids,
            )
            .unwrap();
        let signature = proof_from(&owner_key(), &proof.message(&host_key));
        let verified = host
            .owner
            .finish_key_command(&mut host.state.store, &proof.ceremony, &signature, now)
            .unwrap();
        let reserved = Reserved::new(
            Hostname::parse("example.com").unwrap(),
            Hostname::parse(RP_ID).unwrap(),
            [443, 8443]
                .into_iter()
                .filter_map(std::num::NonZeroU16::new)
                .collect(),
            [443]
                .into_iter()
                .filter_map(std::num::NonZeroU16::new)
                .collect(),
        );
        host.state
            .store
            .create_grant(verified, &enrollment, &grant, &reserved, now, &mut entropy)
            .unwrap();
        let route = |port: u16| RouteSpec {
            public: PublicRequest::Tcp(std::num::NonZeroU16::new(port)),
            destination: Destination::Tcp("127.0.0.1:22".parse().unwrap()),
            private_network: false,
            persistent: false,
            lifetime: 600,
        };
        let first = host
            .state
            .store
            .request_route(
                &device_public,
                &enrollment,
                &OperationId::from_bytes([1; 16]),
                route(3100),
                &reserved,
                now,
                &mut entropy,
            )
            .unwrap();
        let second = host
            .state
            .store
            .request_route(
                &device_public,
                &enrollment,
                &OperationId::from_bytes([2; 16]),
                route(3101),
                &reserved,
                now,
                &mut entropy,
            )
            .unwrap();
        let other_key = hybrid_key(24);
        let other_device = public(&other_key);
        let message = enrollment_request_message(&host_key, &other_device, "other", now);
        let signed = VerifiedEnrollmentRequest::verify(
            &host_key,
            other_device.as_bytes(),
            "other",
            now,
            &other_key.sign(&message),
            now,
        )
        .unwrap();
        let other_enrollment = host
            .state
            .store
            .request_enrollment(&signed, now, &mut entropy)
            .unwrap()
            .id;
        let id = enrollment.to_string();
        let other_id = other_enrollment.to_string();
        let first_id = first.id.to_string();
        let second_id = second.id.to_string();
        let first_digest = first
            .digest
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let second_digest = second
            .digest
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        drop(host.state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let server = tokio::spawn(carrothole::api::server::run(
            carrothole::config::HostConfig {
                trusted_http_zone: None,
                integrated: None,
                provision_public_key: None,
                websocket_hosts: Default::default(),
                public_http: false,
                quic: None,
                domain: "example.com".into(),
                state_dir: host.state_dir.clone(),
                management_listen: addr,
                application_listen: "127.0.0.1:0".parse().unwrap(),
                owner_public_key: owner_commitment(),
            },
        ));
        let mut browser = Browser {
            addr,
            cookie: String::new(),
            csrf: String::new(),
        };
        assert_eq!(
            browser
                .send("GET", &format!("enrollments/{id}/route-requests"), None)
                .await
                .0,
            401
        );
        let (status, _, options) = browser.send("POST", "sign-in/challenges", None).await;
        assert_eq!(status, 200);
        let assertion = sign(&mut auth, &options);
        let (status, headers, _) = browser
            .send("POST", "sign-in/finish", Some(&assertion))
            .await;
        assert_eq!(status, 204);
        let header = |prefix: &str| {
            headers
                .lines()
                .find_map(|line| line.strip_prefix(prefix))
                .unwrap()
                .to_owned()
        };
        browser.cookie = header("set-cookie: ").split(';').next().unwrap().to_owned();
        browser.csrf = header("x-carrothole-csrf: ");

        let (status, _, page) = browser.send("GET", "enrollments?limit=100", None).await;
        assert_eq!(status, 200);
        let devices = page["items"].as_array().unwrap();
        let device = devices.iter().find(|row| row["id"] == id).unwrap();
        assert_eq!(device["activeGrants"], 1);
        assert_eq!(device["pendingRequests"], 2);
        let other = devices.iter().find(|row| row["id"] == other_id).unwrap();
        assert!(other.get("pendingRequests").is_none());
        assert!(!page.to_string().contains("127.0.0.1"));
        let first_path = format!("enrollments/{id}/route-requests?limit=1");
        let (status, _, first_page) = browser.send("GET", &first_path, None).await;
        assert_eq!(status, 200);
        assert_eq!(first_page["items"].as_array().unwrap().len(), 1);
        let token = first_page["nextPageToken"].as_str().unwrap().to_owned();
        assert_eq!(
            browser
                .send(
                    "GET",
                    &format!("enrollments/{other_id}/route-requests?limit=1&pageToken={token}"),
                    None
                )
                .await
                .0,
            400
        );
        let (status, _, second_page) = browser
            .send(
                "GET",
                &format!("enrollments/{id}/route-requests?limit=1&pageToken={token}"),
                None,
            )
            .await;
        assert_eq!(status, 200);
        assert_ne!(first_page["items"][0]["id"], second_page["items"][0]["id"]);
        assert_eq!(
            browser
                .send(
                    "GET",
                    &format!("enrollments/{id}/route-requests?limit=1&pageToken={token}"),
                    None
                )
                .await
                .0,
            400
        );
        let (_, _, other_list) = browser
            .send(
                "GET",
                &format!("enrollments/{other_id}/route-requests"),
                None,
            )
            .await;
        assert_eq!(other_list["items"].as_array().map(Vec::len), Some(0));

        let start = json!({"verifier":"passkey","action":"request.deny","subject":first_digest,"expectedRevision":2});
        let (status, _, challenge) = browser
            .send("POST", "commands/challenges", Some(&start))
            .await;
        assert_eq!(status, 200);
        let mut proof = sign(&mut auth, &challenge["options"]);
        proof
            .as_object_mut()
            .unwrap()
            .extend(start.as_object().unwrap().clone());
        browser.csrf = "invalid".into();
        assert_eq!(
            browser
                .send(
                    "POST",
                    &format!("route-requests/{first_id}/deny"),
                    Some(&proof)
                )
                .await
                .0,
            403
        );
        browser.csrf = header("x-carrothole-csrf: ");
        let (status, _, denied) = browser
            .send(
                "POST",
                &format!("route-requests/{first_id}/deny"),
                Some(&proof),
            )
            .await;
        assert_eq!(status, 200);
        assert_eq!(denied["status"], "denied");
        let (_, _, page) = browser.send("GET", "enrollments?limit=100", None).await;
        let device = page["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == id)
            .unwrap();
        assert_eq!(device["pendingRequests"], 1);
        assert_eq!(
            browser
                .send(
                    "POST",
                    &format!("route-requests/{first_id}/deny"),
                    Some(&proof)
                )
                .await
                .0,
            401
        );

        let start = json!({"verifier":"passkey","action":"request.confirm","subject":second_digest,"expectedRevision":3});
        let (status, _, challenge) = browser
            .send("POST", "commands/challenges", Some(&start))
            .await;
        assert_eq!(status, 200);
        let mut proof = sign(&mut auth, &challenge["options"]);
        proof
            .as_object_mut()
            .unwrap()
            .extend(start.as_object().unwrap().clone());
        let (status, _, authorization) = browser
            .send(
                "POST",
                &format!("route-requests/{second_id}/confirm"),
                Some(&proof),
            )
            .await;
        assert_eq!(status, 200);
        assert_eq!(authorization["status"], "authorized");
        assert_eq!(authorization["policyRevision"], 4);
        let (_, _, latest) = browser
            .send(
                "GET",
                &format!("enrollments/{id}/route-requests?limit=100"),
                None,
            )
            .await;
        let statuses = latest["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["status"].as_str().unwrap())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(statuses, ["approved", "denied"].into_iter().collect());
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn owner_can_list_add_use_and_remove_passkeys_until_the_last_remains() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut host = Host::new("multi-passkey");
        let mut auth1 = Authenticator::es256(41);
        let mut auth2 = Authenticator::es256(42);
        let options = host.recover(now);
        host.register(&options, &auth1, now);
        drop(host.state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let server = tokio::spawn(carrothole::api::server::run(
            carrothole::config::HostConfig {
                trusted_http_zone: None,
                integrated: None,
                provision_public_key: None,
                websocket_hosts: Default::default(),
                public_http: false,
                quic: None,
                domain: "example.com".into(),
                state_dir: host.state_dir.clone(),
                management_listen: addr,
                application_listen: "127.0.0.1:0".parse().unwrap(),
                owner_public_key: owner_commitment(),
            },
        ));
        async fn sign_in(auth: &mut Authenticator, addr: SocketAddr) -> Browser {
            let mut browser = Browser {
                addr,
                cookie: String::new(),
                csrf: String::new(),
            };
            let (status, _, opts) = browser.send("POST", "sign-in/challenges", None).await;
            assert_eq!(status, 200);
            let assertion = sign(auth, &opts);
            let (status, headers, _) = browser
                .send("POST", "sign-in/finish", Some(&assertion))
                .await;
            assert_eq!(status, 204);
            let header = |prefix: &str| {
                headers
                    .lines()
                    .find_map(|line| line.strip_prefix(prefix))
                    .unwrap()
                    .to_owned()
            };
            browser.cookie = header("set-cookie: ").split(';').next().unwrap().to_owned();
            browser.csrf = header("x-carrothole-csrf: ");
            browser
        }
        let browser1 = sign_in(&mut auth1, addr).await;

        let (status, _, list) = browser1.send("GET", "passkeys", None).await;
        assert_eq!(status, 200);
        assert_eq!(list["items"].as_array().unwrap().len(), 1);
        let auth1_id = list["items"][0]["id"].as_str().unwrap().to_owned();
        let auth1_digest = list["items"][0]["digest"].as_str().unwrap().to_owned();
        let set_digest = list["digest"].as_str().unwrap().to_owned();
        let set_revision = list["revision"].as_u64().unwrap();

        let start = json!({
            "verifier": "passkey",
            "action": "passkey.register",
            "subject": set_digest,
            "expectedRevision": set_revision
        });
        let (status, _, challenge) = browser1
            .send("POST", "commands/challenges", Some(&start))
            .await;
        assert_eq!(status, 200);
        let mut proof = sign(&mut auth1, &challenge["options"]);
        proof
            .as_object_mut()
            .unwrap()
            .extend(start.as_object().unwrap().clone());
        let (status, _, create_opts) = browser1
            .send("POST", "passkeys/add/options", Some(&proof))
            .await;
        assert_eq!(status, 200);

        let challenge_bytes: [u8; 32] = URL_SAFE_NO_PAD
            .decode(create_opts["challenge"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let att = auth2.register_shaped(
            &challenge_bytes,
            Shape {
                kind: "webauthn.create",
                flags: UP | UV | AT,
                ..Shape::default()
            },
        );
        let finish = json!({
            "ceremony": create_opts["ceremony"],
            "credentialId": b64url(&att.credential_id),
            "clientDataJSON": b64url(&att.client_data_json),
            "attestationObject": b64url(&att.attestation_object),
        });
        let (status, _, _) = browser1
            .send("POST", "passkeys/add/finish", Some(&finish))
            .await;
        assert_eq!(status, 204);

        let (status, _, list) = browser1.send("GET", "passkeys", None).await;
        assert_eq!(status, 200);
        let items = list["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        let set_revision = list["revision"].as_u64().unwrap();

        let browser2 = sign_in(&mut auth2, addr).await;
        assert_eq!(browser2.send("GET", "overview", None).await.0, 200);

        let remove1 = json!({
            "verifier": "passkey",
            "action": "passkey.remove",
            "subject": auth1_digest,
            "expectedRevision": set_revision
        });
        let (status, _, challenge) = browser2
            .send("POST", "commands/challenges", Some(&remove1))
            .await;
        assert_eq!(status, 200);
        let mut proof = sign(&mut auth2, &challenge["options"]);
        proof
            .as_object_mut()
            .unwrap()
            .extend(remove1.as_object().unwrap().clone());
        let (status, _, _) = browser2
            .send("POST", &format!("passkeys/{auth1_id}/remove"), Some(&proof))
            .await;
        assert_eq!(status, 204);

        let (status, _, list) = browser2.send("GET", "passkeys", None).await;
        assert_eq!(status, 200);
        let items = list["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        let auth2_id = items[0]["id"].as_str().unwrap().to_owned();
        let auth2_digest = items[0]["digest"].as_str().unwrap().to_owned();
        let set_revision = list["revision"].as_u64().unwrap();

        let remove2 = json!({
            "verifier": "passkey",
            "action": "passkey.remove",
            "subject": auth2_digest,
            "expectedRevision": set_revision
        });
        let (status, _, challenge) = browser2
            .send("POST", "commands/challenges", Some(&remove2))
            .await;
        assert_eq!(status, 200);
        let mut proof = sign(&mut auth2, &challenge["options"]);
        proof
            .as_object_mut()
            .unwrap()
            .extend(remove2.as_object().unwrap().clone());
        let (status, _, err) = browser2
            .send("POST", &format!("passkeys/{auth2_id}/remove"), Some(&proof))
            .await;
        assert_eq!(status, 409);
        assert_eq!(err["error"]["code"], "last-passkey");

        let (status, _, list) = browser2.send("GET", "passkeys", None).await;
        assert_eq!(status, 200);
        assert_eq!(list["items"].as_array().unwrap().len(), 1);
        assert_eq!(list["items"][0]["id"], auth2_id);

        server.abort();
        let _ = server.await;
    }
}

#[test]
fn web_grant_digest_matches_the_dashboard_vector() {
    let enrollment =
        carrothole::identity::EnrollmentId::parse("enr_00112233445566778899aabbccddeeff").unwrap();
    let spec = GrantSpec {
        scope: GrantScope::Tcp(carrothole::policy::PortRange::new(8000, 8001).unwrap()),
        consent: Consent::Confirm,
        private_network: false,
        persistent: false,
        max_lifetime: 3600,
        quota: 1,
        expires_at: 1800000000,
    };
    let digest = spec.creation_digest(&enrollment);
    let actual = digest
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    assert_eq!(
        actual,
        "3df58701de22a3da48281a2fb66ed6ad95b3ad3a5759e44470b75074db08197f"
    );
}
