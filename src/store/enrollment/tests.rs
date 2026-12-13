//! Crate-internal store tests: raw schema attacks through the private connection
//! and owner-only transitions. Synthetic keys, fixed times and temporary dirs.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};

use super::*;
use crate::identity::{EntropyUnavailable, enrollment_request_message, status_request_message};
use crate::store::{BootstrapError, HostState, open_host_state};

const NOW: u64 = 1_800_000_000;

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

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "bunny-hole-a02-unit-{}-{}-{name}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn start(dir: &Path, seed: u32) -> HostState {
    open_host_state(dir, &mut Seeded(seed), Duration::from_millis(100)).unwrap()
}

fn device(n: u8) -> (SigningKey, PublicKey) {
    let key = SigningKey::from_bytes(&[n; 32]);
    let public = PublicKey::from_slice(key.verifying_key().as_bytes()).unwrap();
    (key, public)
}

fn request(host: &PublicKey, n: u8, label: &str, at: u64) -> VerifiedEnrollmentRequest {
    let (key, public) = device(n);
    let message = enrollment_request_message(host, &public, label, at);
    VerifiedEnrollmentRequest::verify(
        host,
        public.as_bytes(),
        label,
        at,
        &key.sign(&message).to_bytes(),
        at,
    )
    .unwrap()
}

fn enroll(state: &mut HostState, n: u8, at: u64) -> EnrollmentView {
    let host = state.identity.public_key();
    state
        .store
        .request_enrollment(
            &request(&host, n, "laptop", at),
            at,
            &mut Seeded(u32::from(n)),
        )
        .unwrap()
}

fn sql(
    store: &mut Store,
    statement: &str,
    values: &[&dyn rusqlite::ToSql],
) -> Result<usize, StoreError> {
    store.transaction(|tx| {
        tx.connection()
            .execute(statement, values)
            .map_err(StoreError::from)
    })
}

fn count(store: &mut Store, table: &str) -> i64 {
    store
        .transaction(|tx| {
            tx.connection()
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                .map_err(StoreError::from)
        })
        .unwrap()
}

#[test]
fn schema_enforces_foreign_keys_and_refuses_newer_versions() {
    let dir = TempDir::new("schema");
    let mut state = start(dir.path(), 1);
    let pragmas: (i64, i64) = state
        .store
        .transaction(|tx| {
            let conn = tx.connection();
            Ok::<_, StoreError>((
                conn.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?,
                conn.query_row("PRAGMA recursive_triggers", [], |r| r.get(0))?,
            ))
        })
        .unwrap();
    assert_eq!(pragmas, (1, 1));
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
        open_host_state(dir.path(), &mut Seeded(2), Duration::from_millis(100)).unwrap_err(),
        BootstrapError::Store(StoreError::UnsupportedSchema)
    );
}

#[test]
fn interrupted_transactions_leave_no_partial_write() {
    let dir = TempDir::new("rollback");
    let mut state = start(dir.path(), 1);
    let insert = "INSERT INTO enrollments (id, public_key, label, status, created_at, expires_at) VALUES (zeroblob(16), zeroblob(32), 'x', 'pending', 1, 2)";
    let failed: Result<(), StoreError> = state.store.transaction(|tx| {
        tx.connection()
            .execute(insert, [])
            .map_err(StoreError::from)?;
        Err(StoreError::Database)
    });
    assert_eq!(failed, Err(StoreError::Database));
    assert_eq!(count(&mut state.store, "enrollments"), 0);

    let store = &mut state.store;
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _: Result<(), StoreError> = store.transaction(|tx| {
            tx.connection().execute(insert, []).unwrap();
            panic!("interrupted");
        });
    }));
    assert!(panicked.is_err());
    assert_eq!(count(&mut state.store, "enrollments"), 0);

    // Committed work survives a restart.
    enroll(&mut state, 1, NOW);
    drop(state);
    let mut state = start(dir.path(), 2);
    assert_eq!(count(&mut state.store, "enrollments"), 1);
}

#[test]
fn schema_rejects_direct_attacks_on_enrollment_state() {
    let dir = TempDir::new("attacks");
    let mut state = start(dir.path(), 1);
    let owner = VerifiedOwner::for_tests();
    let pending = enroll(&mut state, 1, NOW);
    let active = enroll(&mut state, 2, NOW);
    let revoked = enroll(&mut state, 3, NOW);
    state
        .store
        .approve_enrollment(&owner, &active.id, NOW)
        .unwrap();
    state
        .store
        .revoke_enrollment(&owner, &revoked.id, NOW)
        .unwrap();
    let store = &mut state.store;
    let id = |v: &EnrollmentView| v.id.as_bytes().to_vec();
    let key = |v: &EnrollmentView| v.device.as_bytes().to_vec();

    // Identity and deadline are immutable.
    let other = device(9).1.as_bytes().to_vec();
    assert_eq!(
        sql(
            store,
            "UPDATE enrollments SET public_key = ?1 WHERE id = ?2",
            &[&other, &id(&pending)]
        ),
        Err(StoreError::Constraint)
    );
    let later = (NOW + 10 * PENDING_LIFETIME) as i64;
    assert_eq!(
        sql(
            store,
            "UPDATE enrollments SET expires_at = ?1 WHERE id = ?2",
            &[&later, &id(&pending)]
        ),
        Err(StoreError::Constraint)
    );
    // Revocation is terminal and nothing returns to pending.
    for status in ["active", "pending"] {
        assert_eq!(
            sql(
                store,
                "UPDATE enrollments SET status = ?1, expires_at = NULL WHERE id = ?2",
                &[&status, &id(&revoked)]
            ),
            Err(StoreError::Constraint)
        );
    }
    assert_eq!(
        sql(
            store,
            "UPDATE enrollments SET status = 'pending', expires_at = ?1 WHERE id = ?2",
            &[&later, &id(&active)]
        ),
        Err(StoreError::Constraint)
    );
    // Active and revoked rows cannot be deleted, directly or through REPLACE.
    for victim in [&active, &revoked] {
        assert_eq!(
            sql(
                store,
                "DELETE FROM enrollments WHERE id = ?1",
                &[&id(victim)]
            ),
            Err(StoreError::Constraint)
        );
        let fresh = vec![0xee_u8; 16];
        let at = NOW as i64;
        let deadline = at + PENDING_LIFETIME as i64;
        assert_eq!(
            sql(
                store,
                "INSERT OR REPLACE INTO enrollments (id, public_key, label, status, created_at, expires_at) VALUES (?1, ?2, 'laptop', 'pending', ?3, ?4)",
                &[&fresh, &key(victim), &at, &deadline]
            ),
            Err(StoreError::Constraint)
        );
        assert_eq!(
            sql(
                store,
                "REPLACE INTO enrollments (id, public_key, label, status, created_at, expires_at) VALUES (?1, ?2, 'laptop', 'pending', ?3, ?4)",
                &[&id(victim), &key(victim), &at, &deadline]
            ),
            Err(StoreError::Constraint)
        );
    }
    // The revoked-key ledger is append-only.
    assert_eq!(count(store, "revoked_keys"), 1);
    assert_eq!(
        sql(store, "DELETE FROM revoked_keys", &[]),
        Err(StoreError::Constraint)
    );
    assert_eq!(
        sql(store, "UPDATE revoked_keys SET public_key = ?1", &[&other]),
        Err(StoreError::Constraint)
    );
    // Even with the enrollment row gone, a revoked key cannot be inserted again:
    // simulate by checking the ledger trigger on a brand-new ID.
    let fresh = vec![0xdd_u8; 16];
    let at = NOW as i64;
    let deadline = at + PENDING_LIFETIME as i64;
    assert_eq!(
        sql(
            store,
            "INSERT INTO enrollments (id, public_key, label, status, created_at, expires_at) VALUES (?1, ?2, 'laptop', 'pending', ?3, ?4)",
            &[&fresh, &key(&revoked), &at, &deadline]
        ),
        Err(StoreError::Constraint)
    );
    // Pending rows may still be purged.
    assert_eq!(
        sql(
            store,
            "DELETE FROM enrollments WHERE id = ?1",
            &[&id(&pending)]
        ),
        Ok(1)
    );
    let views = [
        state
            .store
            .owner_enrollment_status(&owner, &active.id, NOW)
            .unwrap()
            .status,
        state
            .store
            .owner_enrollment_status(&owner, &revoked.id, NOW)
            .unwrap()
            .status,
    ];
    assert_eq!(views, [EnrollmentStatus::Active, EnrollmentStatus::Revoked]);
}

#[test]
fn approval_requires_an_unexpired_pending_enrollment() {
    let dir = TempDir::new("approval");
    let mut state = start(dir.path(), 1);
    let owner = VerifiedOwner::for_tests();
    let late = enroll(&mut state, 1, NOW);
    let deadline = NOW + PENDING_LIFETIME;
    assert_eq!(
        state.store.approve_enrollment(&owner, &late.id, deadline),
        Err(EnrollmentError::Expired)
    );
    let view = enroll(&mut state, 2, NOW);
    let approved = state
        .store
        .approve_enrollment(&owner, &view.id, deadline - 1)
        .unwrap();
    assert_eq!(approved.status, EnrollmentStatus::Active);
    assert_eq!(
        state
            .store
            .approve_enrollment(&owner, &view.id, deadline - 1),
        Err(EnrollmentError::AlreadyActive)
    );
    let revoked = state
        .store
        .revoke_enrollment(&owner, &view.id, deadline)
        .unwrap();
    assert_eq!(revoked.status, EnrollmentStatus::Revoked);
    assert_eq!(
        state.store.revoke_enrollment(&owner, &view.id, deadline),
        Ok(revoked)
    );
    assert_eq!(
        state.store.approve_enrollment(&owner, &view.id, deadline),
        Err(EnrollmentError::Revoked)
    );
    assert_eq!(
        state
            .store
            .approve_enrollment(&owner, &EnrollmentId([0; 16]), NOW),
        Err(EnrollmentError::NotFound)
    );
}

#[test]
fn duplicate_request_cannot_update_key_or_reactivate_revoked_device() {
    let dir = TempDir::new("duplicate");
    let mut state = start(dir.path(), 1);
    let host = state.identity.public_key();
    let owner = VerifiedOwner::for_tests();
    let view = enroll(&mut state, 1, NOW);
    state
        .store
        .approve_enrollment(&owner, &view.id, NOW)
        .unwrap();
    assert_eq!(
        state.store.request_enrollment(
            &request(&host, 1, "laptop", NOW + 1),
            NOW + 1,
            &mut Seeded(50)
        ),
        Err(EnrollmentError::AlreadyActive)
    );
    state
        .store
        .revoke_enrollment(&owner, &view.id, NOW + 2)
        .unwrap();
    for at in [NOW + 2, NOW + PENDING_LIFETIME * 4] {
        assert_eq!(
            state
                .store
                .request_enrollment(&request(&host, 1, "laptop", at), at, &mut Seeded(60)),
            Err(EnrollmentError::Revoked)
        );
    }
    let (key, public) = device(1);
    let at = NOW + 3;
    let message = status_request_message(&host, &public, &view.id, at);
    let query = VerifiedStatusQuery::verify(
        &host,
        public.as_bytes(),
        view.id,
        at,
        &key.sign(&message).to_bytes(),
        at,
    )
    .unwrap();
    let after = state.store.device_enrollment_status(&query, at).unwrap();
    assert_eq!(after.status, EnrollmentStatus::Revoked);
    assert_eq!(after.device, public);
}

#[test]
fn owner_sees_any_enrollment_without_a_device_proof() {
    let dir = TempDir::new("owner");
    let mut state = start(dir.path(), 1);
    let created = enroll(&mut state, 3, NOW);
    let owner = VerifiedOwner::for_tests();
    assert_eq!(
        state
            .store
            .owner_enrollment_status(&owner, &created.id, NOW),
        Ok(created.clone())
    );
    assert_eq!(
        state
            .store
            .owner_enrollment_status(&owner, &created.id, NOW + PENDING_LIFETIME)
            .unwrap()
            .status,
        EnrollmentStatus::Expired
    );
    assert_eq!(
        state
            .store
            .owner_enrollment_status(&owner, &EnrollmentId([0; 16]), NOW),
        Err(EnrollmentError::NotFound)
    );
}
