//! A02 behavior: host bootstrap, signed discovery descriptor and pending enrollment.
//! Synthetic keys, a fake clock, deterministic entropy and temporary directories only.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use bunny_hole::identity::descriptor::{
    ConnectorEndpoint, Descriptor, DescriptorError, MAX_DESCRIPTOR_BYTES, Transport,
};
use bunny_hole::identity::{
    EnrollmentId, Entropy, EntropyUnavailable, IdentityError, KEY_FILE, KeyError, PublicKey,
    REQUEST_LIFETIME, RequestError, VerifiedEnrollmentRequest, VerifiedStatusQuery,
    enrollment_request_message, load_or_create, status_request_message, verification_phrase,
};
use bunny_hole::store::{
    BootstrapError, DATABASE_FILE, EnrollmentError, EnrollmentStatus, HostState, MAX_PENDING,
    PENDING_LIFETIME, Store, StoreError, open_host_state,
};
use ed25519_dalek::{Signer, SigningKey};

const NOW: u64 = 1_800_000_000;
const BUSY: Duration = Duration::from_millis(100);
const ORIGIN: &str = "https://bunny-hole.example.com";

/// Deterministic entropy: every fill starts with a big-endian counter.
struct Seeded(u32);

impl Entropy for Seeded {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyUnavailable> {
        buf.fill(0xa5);
        let n = self.0.to_be_bytes();
        let len = buf.len().min(4);
        buf[..len].copy_from_slice(&n[..len]);
        self.0 += 1;
        Ok(())
    }
}

/// Fills every byte with one value: fixture host keys use a fixed seed.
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
            "bunny-hole-a02-{}-{}-{name}",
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

fn start(dir: &Path, seed: u32) -> HostState {
    open_host_state(dir, &mut Seeded(seed), BUSY).unwrap()
}

fn device(n: u8) -> (SigningKey, PublicKey) {
    let key = SigningKey::from_bytes(&[n; 32]);
    let public = PublicKey::from_slice(key.verifying_key().as_bytes()).unwrap();
    (key, public)
}

fn enroll_request(
    host: &PublicKey,
    n: u8,
    label: &str,
    issued_at: u64,
    now: u64,
) -> Result<VerifiedEnrollmentRequest, RequestError> {
    let (key, public) = device(n);
    let message = enrollment_request_message(host, &public, label, issued_at);
    VerifiedEnrollmentRequest::verify(
        host,
        public.as_bytes(),
        label,
        issued_at,
        &key.sign(&message).to_bytes(),
        now,
    )
}

fn status_query(
    host: &PublicKey,
    n: u8,
    id: EnrollmentId,
    now: u64,
) -> Result<VerifiedStatusQuery, RequestError> {
    let (key, public) = device(n);
    let message = status_request_message(host, &public, &id, now);
    VerifiedStatusQuery::verify(
        host,
        public.as_bytes(),
        id,
        now,
        &key.sign(&message).to_bytes(),
        now,
    )
}

fn set_status(store: &mut Store, id: &EnrollmentId, status: &str) -> Result<usize, StoreError> {
    store.transaction(|tx| {
        tx.connection()
            .execute(
                "UPDATE enrollments SET status = ?1, expires_at = NULL WHERE id = ?2",
                rusqlite::params![status, id.as_bytes().as_slice()],
            )
            .map_err(StoreError::from)
    })
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

// ---------------------------------------------------------------- bootstrap

#[test]
fn first_start_creates_private_identity_and_restart_reuses_it() {
    let dir = TempDir::new("restart");
    let state_dir = dir.path().join("state");
    let first = start(&state_dir, 1);
    let key = first.identity.public_key();
    assert_eq!(mode(&state_dir), 0o700);
    assert_eq!(mode(&state_dir.join(KEY_FILE)), 0o600);
    assert_eq!(mode(&state_dir.join(DATABASE_FILE)), 0o600);
    assert_eq!(first.store.schema_version(), Ok(1));
    assert_eq!(first.store.host_key(), &key);
    let bytes = fs::read(state_dir.join(KEY_FILE)).unwrap();
    drop(first);

    // Different entropy on restart must not matter: the stored key is reused.
    let second = start(&state_dir, 99);
    assert_eq!(second.identity.public_key(), key);
    assert_eq!(fs::read(state_dir.join(KEY_FILE)).unwrap(), bytes);
    let leftovers: Vec<_> = fs::read_dir(&state_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn missing_identity_beside_existing_database_stops_startup() {
    let dir = TempDir::new("missing");
    drop(start(dir.path(), 1));
    fs::remove_file(dir.path().join(KEY_FILE)).unwrap();
    assert_eq!(
        open_host_state(dir.path(), &mut Seeded(2), BUSY).unwrap_err(),
        BootstrapError::MissingIdentityBesideDatabase
    );
    assert!(!dir.path().join(KEY_FILE).exists(), "identity regenerated");
}

#[test]
fn database_rejects_a_replaced_identity() {
    let dir = TempDir::new("replaced");
    drop(start(dir.path(), 1));
    let other = TempDir::new("replacement");
    load_or_create(other.path(), &mut Seeded(50), true).unwrap();
    fs::copy(other.path().join(KEY_FILE), dir.path().join(KEY_FILE)).unwrap();
    assert_eq!(
        open_host_state(dir.path(), &mut Seeded(3), BUSY).unwrap_err(),
        BootstrapError::Store(StoreError::IdentityMismatch)
    );
}

#[test]
fn interrupted_or_exposed_identity_is_never_regenerated() {
    // A partial key left by an interrupted non-atomic writer.
    let dir = TempDir::new("partial");
    let key = dir.path().join(KEY_FILE);
    fs::write(&key, b"BHK1short").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    for may_create in [true, false] {
        assert_eq!(
            load_or_create(dir.path(), &mut Seeded(1), may_create).unwrap_err(),
            IdentityError::Corrupt
        );
    }
    assert_eq!(fs::read(&key).unwrap(), b"BHK1short");

    // Over-long, wrong magic and exposed permissions.
    let good = TempDir::new("good");
    load_or_create(good.path(), &mut Seeded(1), true).unwrap();
    let mut long = fs::read(good.path().join(KEY_FILE)).unwrap();
    long.push(0);
    fs::write(&key, &long).unwrap();
    assert_eq!(
        load_or_create(dir.path(), &mut Seeded(1), true).unwrap_err(),
        IdentityError::Corrupt
    );
    long.pop();
    long[0] = b'X';
    fs::write(&key, &long).unwrap();
    assert_eq!(
        load_or_create(dir.path(), &mut Seeded(1), true).unwrap_err(),
        IdentityError::Corrupt
    );
    fs::copy(good.path().join(KEY_FILE), &key).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        load_or_create(dir.path(), &mut Seeded(1), true).unwrap_err(),
        IdentityError::Permissions
    );
    fs::remove_file(&key).unwrap();
    symlink(good.path().join(KEY_FILE), &key).unwrap();
    assert_eq!(
        load_or_create(dir.path(), &mut Seeded(1), true).unwrap_err(),
        IdentityError::NotRegularFile
    );

    // A temporary file abandoned before linking does not block creation.
    let abandoned = TempDir::new("abandoned");
    fs::write(
        abandoned.path().join(".host.key.0000000000000000.tmp"),
        b"x",
    )
    .unwrap();
    assert!(load_or_create(abandoned.path(), &mut Seeded(7), true).is_ok());
}

#[test]
fn concurrent_initial_creation_agrees_on_one_identity() {
    let dir = TempDir::new("concurrent-key");
    let keys: Vec<PublicKey> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let path = dir.path();
                scope.spawn(move || {
                    load_or_create(path, &mut Seeded(1000 * (i + 1)), true)
                        .unwrap()
                        .public_key()
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(keys.iter().all(|k| *k == keys[0]));
    let names: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, [KEY_FILE]);
}

#[test]
fn concurrent_first_starts_admit_exactly_one_writer() {
    let dir = TempDir::new("concurrent-start");
    let results: Vec<Result<HostState, BootstrapError>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|i| {
                let path = dir.path();
                scope.spawn(move || open_host_state(path, &mut Seeded(100 * (i + 1)), BUSY))
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut winners = Vec::new();
    for result in results {
        match result {
            Ok(state) => winners.push(state),
            Err(error) => assert_eq!(error, BootstrapError::Store(StoreError::Busy)),
        }
    }
    assert_eq!(winners.len(), 1);
    let key = winners[0].identity.public_key();
    drop(winners);
    assert_eq!(start(dir.path(), 9).identity.public_key(), key);
}

#[test]
fn second_writer_waits_a_bounded_time_then_fails() {
    let dir = TempDir::new("writer");
    let first = start(dir.path(), 1);
    let began = Instant::now();
    assert_eq!(
        Store::open(
            &dir.path().join(DATABASE_FILE),
            &first.identity.public_key(),
            Duration::from_millis(50)
        )
        .unwrap_err(),
        StoreError::Busy
    );
    assert!(began.elapsed() < Duration::from_secs(5));
}

#[test]
fn schema_enforces_foreign_keys_and_refuses_newer_versions() {
    let dir = TempDir::new("schema");
    let mut state = start(dir.path(), 1);
    let enforced: i64 = state
        .store
        .transaction(|tx| {
            tx.connection()
                .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
                .map_err(StoreError::from)
        })
        .unwrap();
    assert_eq!(enforced, 1);
    state
        .store
        .transaction(|tx| {
            tx.connection()
                .pragma_update(None, "user_version", 99)
                .map_err(StoreError::from)
        })
        .unwrap();
    drop(state);
    assert_eq!(
        open_host_state(dir.path(), &mut Seeded(2), BUSY).unwrap_err(),
        BootstrapError::Store(StoreError::UnsupportedSchema)
    );
}

#[test]
fn interrupted_transactions_leave_no_partial_write() {
    let dir = TempDir::new("rollback");
    let mut state = start(dir.path(), 1);
    let host = state.identity.public_key();
    let request = enroll_request(&host, 1, "laptop", NOW, NOW).unwrap();
    let count = |store: &mut Store| -> i64 {
        store
            .transaction(|tx| {
                tx.connection()
                    .query_row("SELECT count(*) FROM enrollments", [], |r| r.get(0))
                    .map_err(StoreError::from)
            })
            .unwrap()
    };

    let failed: Result<(), StoreError> = state.store.transaction(|tx| {
        tx.connection()
            .execute(
                "INSERT INTO enrollments VALUES (zeroblob(16), zeroblob(32), 'x', 'pending', 1, 2)",
                [],
            )
            .map_err(StoreError::from)?;
        Err(StoreError::Database)
    });
    assert_eq!(failed, Err(StoreError::Database));
    assert_eq!(count(&mut state.store), 0);

    let store = &mut state.store;
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _: Result<(), StoreError> = store.transaction(|tx| {
            tx.connection()
                .execute(
                    "INSERT INTO enrollments VALUES (zeroblob(16), zeroblob(32), 'x', 'pending', 1, 2)",
                    [],
                )
                .unwrap();
            panic!("interrupted");
        });
    }));
    assert!(panicked.is_err());
    assert_eq!(count(&mut state.store), 0);

    // Committed work survives a restart.
    state
        .store
        .request_enrollment(&request, NOW, &mut Seeded(1))
        .unwrap();
    drop(state);
    let mut state = start(dir.path(), 2);
    assert_eq!(count(&mut state.store), 1);
}

#[test]
fn schema_rejects_invalid_direct_transitions() {
    let dir = TempDir::new("transitions");
    let mut state = start(dir.path(), 1);
    let host = state.identity.public_key();
    let request = enroll_request(&host, 1, "laptop", NOW, NOW).unwrap();
    let view = state
        .store
        .request_enrollment(&request, NOW, &mut Seeded(1))
        .unwrap();
    let other = device(2).1;
    let change_key: Result<usize, StoreError> = state.store.transaction(|tx| {
        tx.connection()
            .execute(
                "UPDATE enrollments SET public_key = ?1",
                [other.as_bytes().as_slice()],
            )
            .map_err(StoreError::from)
    });
    assert_eq!(change_key, Err(StoreError::Constraint));
    assert_eq!(set_status(&mut state.store, &view.id, "revoked"), Ok(1));
    for status in ["active", "pending"] {
        assert_eq!(
            set_status(&mut state.store, &view.id, status),
            Err(StoreError::Constraint)
        );
    }
}

// ---------------------------------------------------------------- descriptor

fn hex_decode(text: &str) -> Vec<u8> {
    let text = text.trim();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    out.push('\n');
    out
}

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    hex_decode(&fs::read_to_string(path).unwrap())
}

fn endpoints() -> Vec<ConnectorEndpoint> {
    vec![
        ConnectorEndpoint {
            transport: Transport::Wss,
            authority: "bunny-hole.example.com".into(),
        },
        ConnectorEndpoint {
            transport: Transport::Quic,
            authority: "quic.example.com:8443".into(),
        },
    ]
}

/// Synthetic fixture hosts: seed 7 is the expected host, seed 8 an impostor.
fn fixture_descriptor(seed: u8, origin: &str) -> (PublicKey, Vec<u8>) {
    let dir = TempDir::new("fixture-host");
    let identity = load_or_create(dir.path(), &mut Constant(seed), true).unwrap();
    let key = identity.public_key();
    let bytes = Descriptor::new(origin, key, endpoints())
        .unwrap()
        .sign(&identity)
        .unwrap();
    (key, bytes)
}

fn tampered(mut bytes: Vec<u8>) -> Vec<u8> {
    // Flip "quic" to "quid" inside the signed endpoint list.
    let at = bytes.windows(5).position(|w| w == b"quic.").unwrap();
    bytes[at + 3] = b'd';
    bytes
}

/// Regenerate the committed C02 fixtures: `cargo test --test enrollment -- --ignored`.
#[test]
#[ignore]
fn regenerate_descriptor_fixtures() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    fs::create_dir_all(&dir).unwrap();
    let (_, valid) = fixture_descriptor(7, ORIGIN);
    let (_, impostor) = fixture_descriptor(8, ORIGIN);
    let (_, other_origin) = fixture_descriptor(7, "https://bunny-hole.example.net");
    for (name, bytes) in [
        ("descriptor-valid.hex", valid.clone()),
        ("descriptor-tampered.hex", tampered(valid)),
        ("descriptor-impostor.hex", impostor),
        ("descriptor-other-origin.hex", other_origin),
    ] {
        fs::write(dir.join(name), hex_encode(&bytes)).unwrap();
    }
}

#[test]
fn committed_descriptor_fixtures_match_the_signer() {
    let (_, valid) = fixture_descriptor(7, ORIGIN);
    assert_eq!(fixture("descriptor-valid.hex"), valid);
    assert_eq!(fixture("descriptor-tampered.hex"), tampered(valid));
    assert_eq!(
        fixture("descriptor-impostor.hex"),
        fixture_descriptor(8, ORIGIN).1
    );
    assert_eq!(
        fixture("descriptor-other-origin.hex"),
        fixture_descriptor(7, "https://bunny-hole.example.net").1
    );
}

#[test]
fn valid_descriptor_fixture_verifies_with_pinned_key() {
    let (host, _) = fixture_descriptor(7, ORIGIN);
    let bytes = fixture("descriptor-valid.hex");
    for pinned in [None, Some(&host)] {
        let descriptor = Descriptor::verify(&bytes, ORIGIN, pinned).unwrap();
        assert_eq!(descriptor.protocol_version, 1);
        assert_eq!(descriptor.management_origin, ORIGIN);
        assert_eq!(descriptor.host_key, host);
        assert_eq!(descriptor.endpoints, endpoints());
    }
}

#[test]
fn tampered_descriptor_fixture_is_rejected() {
    let (host, _) = fixture_descriptor(7, ORIGIN);
    let bytes = fixture("descriptor-tampered.hex");
    assert_eq!(
        Descriptor::verify(&bytes, ORIGIN, None),
        Err(DescriptorError::BadSignature)
    );
    assert_eq!(
        Descriptor::verify(&bytes, ORIGIN, Some(&host)),
        Err(DescriptorError::BadSignature)
    );
    // Substituting another host key under the original signature also fails.
    let (impostor, _) = fixture_descriptor(8, ORIGIN);
    let mut swapped = fixture("descriptor-valid.hex");
    let at = swapped
        .windows(32)
        .position(|w| w == host.as_bytes())
        .unwrap();
    swapped[at..at + 32].copy_from_slice(impostor.as_bytes());
    assert_eq!(
        Descriptor::verify(&swapped, ORIGIN, None),
        Err(DescriptorError::BadSignature)
    );
}

#[test]
fn swapped_descriptors_are_rejected() {
    let (host, _) = fixture_descriptor(7, ORIGIN);
    // A validly signed descriptor from another host at the pinned origin.
    assert_eq!(
        Descriptor::verify(&fixture("descriptor-impostor.hex"), ORIGIN, Some(&host)),
        Err(DescriptorError::KeyMismatch)
    );
    // The right host's descriptor served from a different origin.
    assert_eq!(
        Descriptor::verify(&fixture("descriptor-other-origin.hex"), ORIGIN, Some(&host)),
        Err(DescriptorError::OriginMismatch)
    );
    assert_eq!(
        Descriptor::verify(
            &fixture("descriptor-valid.hex"),
            "https://example.com",
            None
        ),
        Err(DescriptorError::OriginMismatch)
    );
}

#[test]
fn descriptor_encoding_is_bounded_and_canonical() {
    let valid = fixture("descriptor-valid.hex");
    for end in 0..valid.len() {
        assert!(Descriptor::verify(&valid[..end], ORIGIN, None).is_err());
    }
    let mut trailing = valid.clone();
    trailing.insert(valid.len() - 64, 0);
    assert_eq!(
        Descriptor::verify(&trailing, ORIGIN, None),
        Err(DescriptorError::Malformed)
    );
    assert_eq!(
        Descriptor::verify(&vec![0; MAX_DESCRIPTOR_BYTES + 1], ORIGIN, None),
        Err(DescriptorError::TooLarge)
    );
    // Protocol version follows the 2-byte length and 24-byte tag.
    let mut version = valid.clone();
    version[27] = 2;
    assert_eq!(
        Descriptor::verify(&version, ORIGIN, None),
        Err(DescriptorError::UnsupportedVersion)
    );

    let (host, _) = fixture_descriptor(7, ORIGIN);
    for origin in [
        "https://Bunny-Hole.example.com",
        "https://bunny-hole.example.com/",
        "http://bunny-hole.example.com",
        "https://bunny-hole.example.com:0",
    ] {
        assert_eq!(
            Descriptor::new(origin, host, endpoints()),
            Err(DescriptorError::InvalidOrigin),
            "{origin}"
        );
    }
    let wss = |authority: &str| ConnectorEndpoint {
        transport: Transport::Wss,
        authority: authority.into(),
    };
    for list in [
        vec![],
        vec![wss("a.example.com"); 2],
        (0..9).map(|i| wss(&format!("e{i}.example.com"))).collect(),
        vec![wss("https://a.example.com")],
        vec![wss("A.example.com")],
        vec![wss("a.example.com/path")],
    ] {
        assert_eq!(
            Descriptor::new(ORIGIN, host, list),
            Err(DescriptorError::InvalidEndpoint)
        );
    }
    let big: Vec<_> = (0..8)
        .map(|i| wss(&format!("{}.e{i}.example.com", "a".repeat(63))))
        .collect();
    assert!(Descriptor::new(ORIGIN, host, big).is_ok());
}

#[test]
fn descriptor_is_signed_only_by_its_host() {
    let dir = TempDir::new("signer");
    let state = start(dir.path(), 1);
    let (other, _) = fixture_descriptor(8, ORIGIN);
    let descriptor = Descriptor::new(ORIGIN, other, endpoints()).unwrap();
    assert_eq!(
        descriptor.sign(&state.identity),
        Err(DescriptorError::WrongSigner)
    );
}

// ---------------------------------------------------------------- enrollment

#[test]
fn enrollment_is_pending_with_shared_phrase_and_fifteen_minute_deadline() {
    let dir = TempDir::new("pending");
    let mut state = start(dir.path(), 1);
    let host = state.identity.public_key();
    let request = enroll_request(&host, 1, "laptop", NOW, NOW).unwrap();
    let view = state
        .store
        .request_enrollment(&request, NOW, &mut Seeded(1))
        .unwrap();
    assert_eq!(
        view.status,
        EnrollmentStatus::Pending {
            expires_at: NOW + 15 * 60
        }
    );
    assert_eq!(view.label, "laptop");
    assert_eq!(view.created_at, NOW);

    // The connector derives the phrase from the descriptor's host key on its own.
    let signed = Descriptor::new(ORIGIN, host, endpoints())
        .unwrap()
        .sign(&state.identity)
        .unwrap();
    let pinned = Descriptor::verify(&signed, ORIGIN, None).unwrap().host_key;
    let client_phrase = verification_phrase(&pinned, &device(1).1);
    assert_eq!(view.phrase, client_phrase);
    let text = client_phrase.as_str();
    assert_eq!(text.len(), 19);
    assert!(text.split('-').all(|g| {
        g.len() == 4
            && g.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }));
    assert_ne!(verification_phrase(&pinned, &device(2).1), client_phrase);
    let (other_host, _) = fixture_descriptor(8, ORIGIN);
    assert_ne!(
        verification_phrase(&other_host, &device(1).1),
        client_phrase
    );

    let rendered = view.id.to_string();
    assert!(rendered.starts_with("enr_") && rendered.len() == 36);
    assert_eq!(EnrollmentId::parse(&rendered), Some(view.id));
    for bad in ["", "enr_", &rendered.to_uppercase(), &rendered[..35]] {
        assert_eq!(EnrollmentId::parse(bad), None);
    }
    let second = state
        .store
        .request_enrollment(
            &enroll_request(&host, 2, "laptop", NOW, NOW).unwrap(),
            NOW,
            &mut Seeded(2),
        )
        .unwrap();
    assert_ne!(second.id, view.id);
}

#[test]
fn replayed_request_is_idempotent_and_bounded_in_time() {
    let dir = TempDir::new("replay");
    let mut state = start(dir.path(), 1);
    let host = state.identity.public_key();
    let request = enroll_request(&host, 1, "laptop", NOW, NOW).unwrap();
    let first = state
        .store
        .request_enrollment(&request, NOW, &mut Seeded(1))
        .unwrap();
    // Exact replay a little later: same record, deadline not extended.
    let later = NOW + 100;
    let replay = enroll_request(&host, 1, "laptop", NOW, later).unwrap();
    assert_eq!(
        state
            .store
            .request_enrollment(&replay, later, &mut Seeded(2)),
        Ok(first.clone())
    );
    // Same key, different contents.
    let changed = enroll_request(&host, 1, "desktop", later, later).unwrap();
    assert_eq!(
        state
            .store
            .request_enrollment(&changed, later, &mut Seeded(3)),
        Err(EnrollmentError::Conflict)
    );
    // Signed request outside its window.
    assert_eq!(
        enroll_request(&host, 1, "laptop", NOW, NOW + REQUEST_LIFETIME),
        Err(RequestError::Stale)
    );
    assert!(enroll_request(&host, 1, "laptop", NOW, NOW + REQUEST_LIFETIME - 1).is_ok());
    assert_eq!(
        enroll_request(&host, 1, "laptop", NOW + 61, NOW),
        Err(RequestError::Stale)
    );
    assert!(enroll_request(&host, 1, "laptop", NOW + 60, NOW).is_ok());
    // A request signed for another host cannot be replayed here.
    let (other_host, _) = fixture_descriptor(8, ORIGIN);
    let (key, public) = device(1);
    let foreign = key.sign(&enrollment_request_message(
        &other_host,
        &public,
        "laptop",
        NOW,
    ));
    assert_eq!(
        VerifiedEnrollmentRequest::verify(
            &host,
            public.as_bytes(),
            "laptop",
            NOW,
            &foreign.to_bytes(),
            NOW
        ),
        Err(RequestError::BadSignature)
    );
    let verified_elsewhere = enroll_request(&other_host, 3, "laptop", NOW, NOW).unwrap();
    assert_eq!(
        state
            .store
            .request_enrollment(&verified_elsewhere, NOW, &mut Seeded(4)),
        Err(EnrollmentError::WrongHost)
    );
}

#[test]
fn duplicate_request_cannot_update_key_or_reactivate_revoked_device() {
    let dir = TempDir::new("duplicate");
    let mut state = start(dir.path(), 1);
    let host = state.identity.public_key();
    let request = enroll_request(&host, 1, "laptop", NOW, NOW).unwrap();
    let view = state
        .store
        .request_enrollment(&request, NOW, &mut Seeded(1))
        .unwrap();

    // Owner approval is A03's; simulate its durable effect.
    assert_eq!(set_status(&mut state.store, &view.id, "active"), Ok(1));
    assert_eq!(
        state
            .store
            .request_enrollment(&request, NOW + 1, &mut Seeded(2)),
        Err(EnrollmentError::AlreadyActive)
    );
    assert_eq!(set_status(&mut state.store, &view.id, "revoked"), Ok(1));
    for (label, at) in [("laptop", NOW + 2), ("laptop", NOW + PENDING_LIFETIME * 4)] {
        let again = enroll_request(&host, 1, label, at, at).unwrap();
        assert_eq!(
            state.store.request_enrollment(&again, at, &mut Seeded(3)),
            Err(EnrollmentError::Revoked)
        );
    }
    let query = status_query(&host, 1, view.id, NOW + 3).unwrap();
    let after = state
        .store
        .device_enrollment_status(&query, NOW + 3)
        .unwrap();
    assert_eq!(after.status, EnrollmentStatus::Revoked);
    assert_eq!(after.device, device(1).1);
}

#[test]
fn malformed_keys_and_requests_are_rejected() {
    let dir = TempDir::new("malformed");
    let state = start(dir.path(), 1);
    let host = state.identity.public_key();
    assert_eq!(PublicKey::from_slice(&[]), Err(KeyError::Length));
    assert_eq!(PublicKey::from_slice(&[9; 31]), Err(KeyError::Length));
    assert_eq!(PublicKey::from_slice(&[9; 33]), Err(KeyError::Length));
    let mut identity_point = [0u8; 32];
    identity_point[0] = 1;
    // p + 1 encodes y = 1 non-canonically.
    let mut non_canonical = [0xffu8; 32];
    non_canonical[0] = 0xee;
    non_canonical[31] = 0x7f;
    for bad in [identity_point, non_canonical, [0u8; 32]] {
        assert!(PublicKey::from_slice(&bad).is_err(), "{bad:?}");
    }

    let (key, public) = device(1);
    let message = enrollment_request_message(&host, &public, "laptop", NOW);
    let signature = key.sign(&message).to_bytes();
    assert_eq!(
        VerifiedEnrollmentRequest::verify(&host, &[1; 31], "laptop", NOW, &signature, NOW),
        Err(RequestError::MalformedKey(KeyError::Length))
    );
    assert!(matches!(
        VerifiedEnrollmentRequest::verify(&host, &identity_point, "laptop", NOW, &signature, NOW),
        Err(RequestError::MalformedKey(_))
    ));
    let mut flipped = signature;
    flipped[0] ^= 1;
    assert_eq!(
        VerifiedEnrollmentRequest::verify(&host, public.as_bytes(), "laptop", NOW, &flipped, NOW),
        Err(RequestError::BadSignature)
    );
    let other = device(2).1;
    assert_eq!(
        VerifiedEnrollmentRequest::verify(&host, other.as_bytes(), "laptop", NOW, &signature, NOW),
        Err(RequestError::BadSignature)
    );
    for label in [
        "",
        " laptop",
        "laptop ",
        "lap\ttop",
        "läptop",
        &"x".repeat(65),
    ] {
        assert_eq!(
            enroll_request(&host, 1, label, NOW, NOW),
            Err(RequestError::InvalidLabel),
            "{label:?}"
        );
    }
    assert!(enroll_request(&host, 1, &"x".repeat(64), NOW, NOW).is_ok());
}

#[test]
fn expired_pending_records_cannot_be_used_and_are_replaced() {
    let dir = TempDir::new("expiry");
    let mut state = start(dir.path(), 1);
    let host = state.identity.public_key();
    let request = enroll_request(&host, 1, "laptop", NOW, NOW).unwrap();
    let view = state
        .store
        .request_enrollment(&request, NOW, &mut Seeded(1))
        .unwrap();
    let deadline = NOW + PENDING_LIFETIME;
    let status_at = |store: &Store, at: u64| {
        store
            .device_enrollment_status(&status_query(&host, 1, view.id, at).unwrap(), at)
            .map(|v| v.status)
    };
    assert_eq!(
        status_at(&state.store, deadline - 1),
        Ok(EnrollmentStatus::Pending {
            expires_at: deadline
        })
    );
    assert_eq!(
        status_at(&state.store, deadline),
        Ok(EnrollmentStatus::Expired)
    );

    // A fresh request after the deadline gets a new record and deadline.
    let fresh = enroll_request(&host, 1, "laptop", deadline, deadline).unwrap();
    let renewed = state
        .store
        .request_enrollment(&fresh, deadline, &mut Seeded(2))
        .unwrap();
    assert_ne!(renewed.id, view.id);
    assert_eq!(
        renewed.status,
        EnrollmentStatus::Pending {
            expires_at: deadline + PENDING_LIFETIME
        }
    );
    assert_eq!(
        status_at(&state.store, deadline),
        Err(EnrollmentError::NotFound)
    );
}

#[test]
fn admission_is_bounded_under_saturation() {
    let dir = TempDir::new("saturation");
    let mut state = start(dir.path(), 1);
    let host = state.identity.public_key();
    let mut ids = Seeded(1);
    let mut first = None;
    for n in 0..MAX_PENDING {
        let request = enroll_request(&host, n as u8 + 1, "device", NOW, NOW).unwrap();
        let view = state
            .store
            .request_enrollment(&request, NOW, &mut ids)
            .unwrap();
        first.get_or_insert(view);
    }
    let overflow = enroll_request(&host, 200, "device", NOW, NOW).unwrap();
    assert_eq!(
        state.store.request_enrollment(&overflow, NOW, &mut ids),
        Err(EnrollmentError::Saturated)
    );
    // Replays of admitted requests still answer; nothing new was stored.
    let replay = enroll_request(&host, 1, "device", NOW, NOW).unwrap();
    assert_eq!(
        state.store.request_enrollment(&replay, NOW + 1, &mut ids),
        Ok(first.unwrap())
    );
    let pending: i64 = state
        .store
        .transaction(|tx| {
            tx.connection()
                .query_row("SELECT count(*) FROM enrollments", [], |r| r.get(0))
                .map_err(StoreError::from)
        })
        .unwrap();
    assert_eq!(pending, i64::from(MAX_PENDING));
    // Admission resumes once the pending set expires.
    let later = NOW + PENDING_LIFETIME;
    let overflow = enroll_request(&host, 200, "device", later, later).unwrap();
    assert!(
        state
            .store
            .request_enrollment(&overflow, later, &mut ids)
            .is_ok()
    );
}

#[test]
fn status_is_visible_only_to_the_requesting_key() {
    let dir = TempDir::new("status");
    let mut state = start(dir.path(), 1);
    let host = state.identity.public_key();
    let request = enroll_request(&host, 1, "laptop", NOW, NOW).unwrap();
    let view = state
        .store
        .request_enrollment(&request, NOW, &mut Seeded(1))
        .unwrap();
    let own = status_query(&host, 1, view.id, NOW).unwrap();
    assert_eq!(
        state.store.device_enrollment_status(&own, NOW),
        Ok(view.clone())
    );
    // Another device, even an enrolled one, sees the same answer as for an unknown ID.
    state
        .store
        .request_enrollment(
            &enroll_request(&host, 2, "other", NOW, NOW).unwrap(),
            NOW,
            &mut Seeded(2),
        )
        .unwrap();
    let foreign = status_query(&host, 2, view.id, NOW).unwrap();
    assert_eq!(
        state.store.device_enrollment_status(&foreign, NOW),
        Err(EnrollmentError::NotFound)
    );
    let zero = EnrollmentId::parse("enr_00000000000000000000000000000000").unwrap();
    let unknown = status_query(&host, 1, zero, NOW).unwrap();
    assert_eq!(
        state.store.device_enrollment_status(&unknown, NOW),
        Err(EnrollmentError::NotFound)
    );
    // A status proof is bound to one enrollment ID and expires.
    let (key, public) = device(1);
    let other_id = EnrollmentId::parse("enr_0123456789abcdef0123456789abcdef").unwrap();
    let signature = key.sign(&status_request_message(&host, &public, &other_id, NOW));
    assert_eq!(
        VerifiedStatusQuery::verify(
            &host,
            public.as_bytes(),
            view.id,
            NOW,
            &signature.to_bytes(),
            NOW
        ),
        Err(RequestError::BadSignature)
    );
    assert_eq!(
        status_query(&host, 1, view.id, NOW).and_then(|_| {
            let message = status_request_message(&host, &public, &view.id, NOW);
            VerifiedStatusQuery::verify(
                &host,
                public.as_bytes(),
                view.id,
                NOW,
                &key.sign(&message).to_bytes(),
                NOW + REQUEST_LIFETIME,
            )
        }),
        Err(RequestError::Stale)
    );
}

// ---------------------------------------------------------------- redaction

#[test]
fn debug_and_errors_never_reveal_key_material() {
    let dir = TempDir::new("redaction");
    let state = open_host_state(dir.path(), &mut Constant(0x42), BUSY).unwrap();
    let file = fs::read(dir.path().join(KEY_FILE)).unwrap();
    let seed = &file[4..];
    let seed_hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
    let seed_debug = format!("{seed:?}");
    let seed_fragment = &seed_debug[1..seed_debug.len() - 1];
    let rendered = [
        format!("{:?}", state.identity),
        format!("{state:?}"),
        format!("{:?}", state.store),
    ];
    assert!(rendered[0].contains("<redacted>"));
    for text in &rendered {
        assert!(!text.contains(&seed_hex), "{text}");
        assert!(!text.contains(seed_fragment), "{text}");
        assert!(!text.contains("4242424242"), "{text}");
    }
    let errors = [
        BootstrapError::MissingIdentityBesideDatabase.to_string(),
        BootstrapError::Identity(IdentityError::Corrupt).to_string(),
        StoreError::Constraint.to_string(),
        EnrollmentError::Revoked.to_string(),
    ];
    for text in errors {
        assert!(!text.contains(&seed_hex) && !text.is_empty());
    }
}
