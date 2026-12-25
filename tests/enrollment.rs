//! A02 behavior: host bootstrap, signed discovery descriptor and pending enrollment.
//! Synthetic keys, a fake clock, deterministic entropy and temporary directories only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use carrothole::identity::descriptor::{
    ConnectorEndpoint, Descriptor, DescriptorError, MAX_DESCRIPTOR_BYTES, Transport,
};
use carrothole::identity::{
    ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, HostIdentity, PUBLIC_KEY_LEN, SEED_LEN,
    SIGNATURE_LEN, Signature,
};
use carrothole::identity::{
    EnrollmentId, Entropy, EntropyUnavailable, IdentityError, KEY_FILE, KeyError, PublicKey,
    REQUEST_LIFETIME, RequestError, VerifiedEnrollmentRequest, VerifiedStatusQuery,
    enrollment_request_message, host_fingerprint, load_or_create, status_request_message,
    verification_phrase,
};
use carrothole::store::{
    BootstrapError, DATABASE_FILE, EnrollmentError, EnrollmentStatus, HostState, MAX_PENDING,
    PENDING_LIFETIME, Store, StoreError, open_host_state,
};
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

const NOW: u64 = 1_800_000_000;
const BUSY: Duration = Duration::from_millis(100);
const ORIGIN: &str = "https://carrothole.example.com";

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
            "carrothole-a02-{}-{}-{name}",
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

fn device(n: u8) -> (HostIdentity, PublicKey) {
    let key = HostIdentity::from_seed(&Zeroizing::new([n; SEED_LEN])).unwrap();
    let public = key.public_key();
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
        &key.sign(&message),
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
    VerifiedStatusQuery::verify(host, public.as_bytes(), id, now, &key.sign(&message), now)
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
    assert_eq!(first.store.schema_version(), Ok(8));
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
    fs::write(&key, b"BHK2short").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    for may_create in [true, false] {
        assert_eq!(
            load_or_create(dir.path(), &mut Seeded(1), may_create).unwrap_err(),
            IdentityError::Corrupt
        );
    }
    assert_eq!(fs::read(&key).unwrap(), b"BHK2short");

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

fn temporary_files(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".tmp"))
        .collect()
}

#[test]
fn abandoned_temporary_key_files_are_removed_on_startup() {
    // Interrupted before linking: the next start creates a key and cleans up.
    let dir = TempDir::new("cleanup-create");
    fs::write(
        dir.path().join(".host.key.00000000000000aa.tmp"),
        b"BHK2partial",
    )
    .unwrap();
    load_or_create(dir.path(), &mut Seeded(1), true).unwrap();
    assert!(temporary_files(dir.path()).is_empty());
    // Left beside an existing key: loading cleans up and keeps the key.
    let key = fs::read(dir.path().join(KEY_FILE)).unwrap();
    fs::write(
        dir.path().join(".host.key.00000000000000bb.tmp"),
        b"BHK2partial",
    )
    .unwrap();
    fs::write(dir.path().join("unrelated.tmp"), b"keep").unwrap();
    load_or_create(dir.path(), &mut Seeded(2), false).unwrap();
    assert_eq!(temporary_files(dir.path()), ["unrelated.tmp"]);
    assert_eq!(fs::read(dir.path().join(KEY_FILE)).unwrap(), key);
}

#[test]
fn key_file_owned_by_another_user_is_rejected() {
    let dir = TempDir::new("owner");
    load_or_create(dir.path(), &mut Seeded(1), true).unwrap();
    let key = dir.path().join(KEY_FILE);
    let me = fs::metadata("/proc/self").unwrap().uid();
    // Only a privileged test run can give a file away; CI runs as root.
    if std::os::unix::fs::chown(&key, Some(me.wrapping_add(1)), None).is_err() {
        eprintln!("skipped: cannot change file ownership without privilege");
        return;
    }
    assert_eq!(
        load_or_create(dir.path(), &mut Seeded(2), false).unwrap_err(),
        IdentityError::WrongOwner
    );
}

#[test]
fn insecure_state_directory_or_database_stops_startup() {
    let dir = TempDir::new("insecure-dir");
    let state_dir = dir.path().join("state");
    fs::create_dir(&state_dir).unwrap();
    for mode in [0o770, 0o702, 0o777] {
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            open_host_state(&state_dir, &mut Seeded(1), BUSY).unwrap_err(),
            BootstrapError::InsecureStateDir
        );
    }
    assert!(!state_dir.join(KEY_FILE).exists());
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let linked = dir.path().join("linked");
    symlink(&state_dir, &linked).unwrap();
    assert_eq!(
        open_host_state(&linked, &mut Seeded(1), BUSY).unwrap_err(),
        BootstrapError::InsecureStateDir
    );

    drop(start(&state_dir, 1));
    let database = state_dir.join(DATABASE_FILE);
    for mode in [0o604, 0o644, 0o606] {
        fs::set_permissions(&database, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            open_host_state(&state_dir, &mut Seeded(2), BUSY).unwrap_err(),
            BootstrapError::Store(StoreError::InsecurePermissions)
        );
    }
    fs::set_permissions(&database, fs::Permissions::from_mode(0o600)).unwrap();
    drop(start(&state_dir, 3));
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

/// An opener waiting for the write lock must not hold a lock that keeps the current
/// writer from committing; otherwise overlapping first starts all time out.
#[test]
fn waiting_opener_does_not_block_the_current_writer_from_committing() {
    let dir = TempDir::new("waiting-opener");
    let path = dir.path().join(DATABASE_FILE);
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    let key = device(7).1;
    let writer = rusqlite::Connection::open(&path).unwrap();
    writer.busy_timeout(Duration::from_secs(2)).unwrap();
    writer
        .execute_batch("BEGIN IMMEDIATE; CREATE TABLE unrelated (x);")
        .unwrap();
    std::thread::scope(|scope| {
        let opener = scope.spawn(|| Store::open(&path, &key, Duration::from_secs(10)));
        // Let the opener reach its lock wait before the writer commits.
        std::thread::sleep(Duration::from_millis(500));
        let committed = writer.execute_batch("COMMIT");
        drop(writer);
        assert!(committed.is_ok(), "writer could not commit: {committed:?}");
        let store = opener.join().unwrap().unwrap();
        assert_eq!(store.host_key(), &key);
    });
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
            authority: "carrothole.example.com".into(),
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
    let bytes = Descriptor::new(origin, key.clone(), endpoints())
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
    let (_, other_origin) = fixture_descriptor(7, "https://carrothole.example.net");
    for (name, bytes) in [
        ("descriptor-valid.hex", valid.clone()),
        ("descriptor-tampered.hex", tampered(valid)),
        ("descriptor-impostor.hex", impostor),
        ("descriptor-other-origin.hex", other_origin),
    ] {
        fs::write(dir.join(name), hex_encode(&bytes)).unwrap();
    }
}

/// The descriptor, the R01 `Hello` and the A05 transcript share one transport type
/// and one byte code: QUIC is 1 and WSS is 2.
#[test]
fn descriptor_endpoints_use_the_shared_transport_code() {
    let shared: carrothole::transport::Transport = Transport::Quic;
    assert_eq!(shared.code(), 1);
    assert_eq!(Transport::Wss.code(), 2);
    for t in [Transport::Quic, Transport::Wss] {
        assert_eq!(Transport::from_code(t.code()), Some(t));
    }
    assert_eq!(Transport::from_code(0), None);
    assert_eq!(Transport::from_code(3), None);
    let (_, bytes) = fixture_descriptor(7, ORIGIN);
    for (endpoint, authority) in [
        (Transport::Wss, &b"carrothole.example.com"[..]),
        (Transport::Quic, &b"quic.example.com:8443"[..]),
    ] {
        let at = bytes
            .windows(authority.len())
            .rposition(|w| w == authority)
            .unwrap();
        // code, u16 length, authority
        assert_eq!(bytes[at - 3], endpoint.code());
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
        fixture_descriptor(7, "https://carrothole.example.net").1
    );
}

#[test]
fn valid_descriptor_fixture_verifies_with_pinned_key() {
    let (host, _) = fixture_descriptor(7, ORIGIN);
    let bytes = fixture("descriptor-valid.hex");
    for pinned in [None, Some(&host)] {
        let descriptor = Descriptor::verify(&bytes, ORIGIN, pinned).unwrap();
        assert_eq!(descriptor.protocol_version, 2);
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
        .windows(PUBLIC_KEY_LEN)
        .position(|w| w == host.as_bytes())
        .unwrap();
    swapped[at..at + PUBLIC_KEY_LEN].copy_from_slice(impostor.as_bytes());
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
    trailing.insert(valid.len() - SIGNATURE_LEN, 0);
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
    version[27] = 3;
    assert_eq!(
        Descriptor::verify(&version, ORIGIN, None),
        Err(DescriptorError::UnsupportedVersion)
    );

    let (host, _) = fixture_descriptor(7, ORIGIN);
    for origin in [
        "https://Carrothole.example.com",
        "https://carrothole.example.com/",
        "http://carrothole.example.com",
        "https://carrothole.example.com:0",
    ] {
        assert_eq!(
            Descriptor::new(origin, host.clone(), endpoints()),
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
            Descriptor::new(ORIGIN, host.clone(), list),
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
    let signed = Descriptor::new(ORIGIN, host.clone(), endpoints())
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
        VerifiedEnrollmentRequest::verify(&host, public.as_bytes(), "laptop", NOW, &foreign, NOW),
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
fn malformed_keys_and_requests_are_rejected() {
    let dir = TempDir::new("malformed");
    let state = start(dir.path(), 1);
    let host = state.identity.public_key();
    assert_eq!(PublicKey::from_slice(&[]), Err(KeyError::Length));
    assert_eq!(
        PublicKey::from_slice(&vec![9; PUBLIC_KEY_LEN - 1]),
        Err(KeyError::Length)
    );
    assert_eq!(
        PublicKey::from_slice(&vec![9; PUBLIC_KEY_LEN + 1]),
        Err(KeyError::Length)
    );
    let (key, public) = device(1);
    let mut identity_point = public.as_bytes().to_vec();
    identity_point[..ED25519_PUBLIC_KEY_LEN].fill(0);
    identity_point[0] = 1;
    // p + 1 encodes y = 1 non-canonically.
    let mut non_canonical = public.as_bytes().to_vec();
    non_canonical[..ED25519_PUBLIC_KEY_LEN].fill(u8::MAX);
    non_canonical[0] = 0xee;
    non_canonical[31] = 0x7f;
    let mut zero_ed = public.as_bytes().to_vec();
    zero_ed[..ED25519_PUBLIC_KEY_LEN].fill(0);
    for bad in [identity_point.clone(), non_canonical, zero_ed] {
        assert!(PublicKey::from_slice(&bad).is_err(), "{bad:?}");
    }

    let message = enrollment_request_message(&host, &public, "laptop", NOW);
    let signature = key.sign(&message);
    assert_eq!(
        VerifiedEnrollmentRequest::verify(
            &host,
            &vec![1; PUBLIC_KEY_LEN - 1],
            "laptop",
            NOW,
            &signature,
            NOW
        ),
        Err(RequestError::MalformedKey(KeyError::Length))
    );
    assert!(matches!(
        VerifiedEnrollmentRequest::verify(&host, &identity_point, "laptop", NOW, &signature, NOW),
        Err(RequestError::MalformedKey(_))
    ));
    let mut flipped_bytes = *signature.as_bytes();
    flipped_bytes[0] ^= 1;
    let flipped = Signature::from_bytes(flipped_bytes);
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
        "café",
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
    let again = enroll_request(&host, 201, "device", NOW, NOW).unwrap();
    assert_eq!(
        state.store.request_enrollment(&again, NOW + 2, &mut ids),
        Err(EnrollmentError::Saturated)
    );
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
        VerifiedStatusQuery::verify(&host, public.as_bytes(), view.id, NOW, &signature, NOW),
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
                &key.sign(&message),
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

// ---------------------------------------------------------------- signatures

/// RFC 8032 secret scalar for a seed (clamped low half of SHA-512).
fn secret_scalar(seed: &[u8; 32]) -> Scalar {
    let digest = Sha512::digest(seed);
    let mut a = [0u8; 32];
    a.copy_from_slice(&digest[..32]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    Scalar::from_bytes_mod_order(a)
}

/// A signature whose R is the identity point (small order). Cofactorless
/// non-strict verification accepts it; strict verification must not.
fn small_order_r_signature(seed: &[u8; 32], public: &PublicKey, message: &[u8]) -> [u8; 64] {
    let mut r = [0u8; 32];
    r[0] = 1;
    let mut hasher = Sha512::new();
    hasher.update(r);
    hasher.update(&public.as_bytes()[..ED25519_PUBLIC_KEY_LEN]);
    hasher.update(message);
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&hasher.finalize());
    let s = Scalar::from_bytes_mod_order_wide(&wide) * secret_scalar(seed);
    let mut signature = [0u8; 64];
    signature[..32].copy_from_slice(&r);
    signature[32..].copy_from_slice(&s.to_bytes());
    signature
}

#[test]
fn small_order_r_signature_is_rejected() {
    let dir = TempDir::new("small-order");
    let state = start(dir.path(), 1);
    let host = state.identity.public_key();
    let seed = [4u8; 32];
    let (hybrid_key, public) = device(4);
    let message = enrollment_request_message(&host, &public, "laptop", NOW);
    let forged_ed = small_order_r_signature(&seed, &public, &message);
    // Keep the ML-DSA-65 half completely valid so only strict Ed25519 rejects it.
    let mut forged_hybrid = *hybrid_key.sign(&message).as_bytes();
    forged_hybrid[..ED25519_SIGNATURE_LEN].copy_from_slice(&forged_ed);
    let forged = Signature::from_bytes(forged_hybrid);
    // The vector is a valid cofactorless Ed25519 signature, so only strictness rejects it.
    let ed_pk: [u8; 32] = public.as_bytes()[..ED25519_PUBLIC_KEY_LEN]
        .try_into()
        .unwrap();
    let lenient = ed25519_dalek::VerifyingKey::from_bytes(&ed_pk).unwrap();
    assert!(
        ed25519_dalek::Verifier::verify(
            &lenient,
            &message,
            &ed25519_dalek::Signature::from_bytes(&forged_ed)
        )
        .is_ok()
    );
    assert!(!public.verify(&message, &forged));
    assert_eq!(
        VerifiedEnrollmentRequest::verify(&host, public.as_bytes(), "laptop", NOW, &forged, NOW),
        Err(RequestError::BadSignature)
    );
}

#[test]
fn malleated_signature_with_non_canonical_s_is_rejected() {
    let dir = TempDir::new("malleable");
    let state = start(dir.path(), 1);
    let host = state.identity.public_key();
    let (key, public) = device(5);
    let message = enrollment_request_message(&host, &public, "laptop", NOW);
    let signature = key.sign(&message);
    assert!(public.verify(&message, &signature));
    // S + L verifies the same equation but is not the canonical encoding.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut malleated_bytes = *signature.as_bytes();
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(malleated_bytes[32 + i]) + u16::from(L[i]) + carry;
        malleated_bytes[32 + i] = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    let malleated = Signature::from_bytes(malleated_bytes);
    assert_ne!(malleated, signature);
    assert!(!public.verify(&message, &malleated));
    assert_eq!(
        VerifiedEnrollmentRequest::verify(&host, public.as_bytes(), "laptop", NOW, &malleated, NOW),
        Err(RequestError::BadSignature)
    );
}

#[test]
fn status_query_verified_for_another_host_is_rejected() {
    let dir = TempDir::new("cross-host");
    let mut state = start(dir.path(), 1);
    let host = state.identity.public_key();
    let request = enroll_request(&host, 1, "laptop", NOW, NOW).unwrap();
    let view = state
        .store
        .request_enrollment(&request, NOW, &mut Seeded(1))
        .unwrap();
    // Same device, same enrollment ID, but proven to another host.
    let (other_host, _) = fixture_descriptor(8, ORIGIN);
    let foreign = status_query(&other_host, 1, view.id, NOW).unwrap();
    assert_eq!(
        state.store.device_enrollment_status(&foreign, NOW),
        Err(EnrollmentError::WrongHost)
    );
    let own = status_query(&host, 1, view.id, NOW).unwrap();
    assert_eq!(state.store.device_enrollment_status(&own, NOW), Ok(view));
}

#[test]
fn host_fingerprint_is_full_length_and_key_specific() {
    let (seven, _) = fixture_descriptor(7, ORIGIN);
    let (eight, _) = fixture_descriptor(8, ORIGIN);
    let fingerprint = host_fingerprint(&seven);
    let digits = fingerprint.strip_prefix("sha256:").unwrap();
    assert_eq!(digits.len(), 64);
    assert!(
        digits
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert_eq!(host_fingerprint(&seven), fingerprint);
    assert_ne!(host_fingerprint(&eight), fingerprint);
}
