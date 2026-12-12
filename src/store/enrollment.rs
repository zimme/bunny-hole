//! Pending device enrollment. Admission is bounded, a key has at most one
//! enrollment, and no route authority is ever issued here: an enrollment carries no
//! grants until an authenticated owner approves it (A03/A04).

use std::fmt;

use rusqlite::{Connection, OptionalExtension, params};

use crate::identity::{
    EnrollmentId, Entropy, PublicKey, VerificationPhrase, VerifiedEnrollmentRequest, VerifiedOwner,
    VerifiedStatusQuery, verification_phrase,
};

use super::{Store, StoreError};

/// Pending registrations admitted at once; further requests are denied.
pub const MAX_PENDING: u32 = 64;
/// A pending enrollment expires this many seconds after creation.
pub const PENDING_LIFETIME: u64 = 15 * 60;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnrollmentStatus {
    Pending {
        expires_at: u64,
    },
    /// Pending past its deadline; it can no longer be approved.
    Expired,
    Active,
    Revoked,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnrollmentView {
    pub id: EnrollmentId,
    pub label: String,
    pub device: PublicKey,
    pub phrase: VerificationPhrase,
    pub status: EnrollmentStatus,
    pub created_at: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnrollmentError {
    /// Too many pending enrollments; retry after some expire or are decided.
    Saturated,
    /// The key already has an enrollment with different request contents.
    Conflict,
    AlreadyActive,
    /// Revocation is terminal; the key cannot enroll again.
    Revoked,
    /// Unknown enrollment, or one the caller may not see. Deliberately identical.
    NotFound,
    /// The request was verified for a different host.
    WrongHost,
    IdCollision,
    EntropyUnavailable,
    Store(StoreError),
}

impl fmt::Display for EnrollmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(e) => e.fmt(f),
            other => write!(f, "enrollment rejected: {other:?}"),
        }
    }
}

impl std::error::Error for EnrollmentError {}

impl From<StoreError> for EnrollmentError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<rusqlite::Error> for EnrollmentError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Store(error.into())
    }
}

struct Row {
    id: [u8; 16],
    label: String,
    status: String,
    created_at: i64,
    expires_at: Option<i64>,
}

impl Store {
    /// Admit a verified request as a pending enrollment, or return the existing one
    /// for an exact replay. A replay never extends the deadline or changes the key.
    pub fn request_enrollment(
        &mut self,
        request: &VerifiedEnrollmentRequest,
        now: u64,
        ids: &mut dyn Entropy,
    ) -> Result<EnrollmentView, EnrollmentError> {
        if request.host != self.host {
            return Err(EnrollmentError::WrongHost);
        }
        let now_sql = sql_time(now)?;
        let host = self.host;
        self.transaction(|tx| {
            let conn = tx.connection();
            conn.execute(
                "DELETE FROM enrollments WHERE status = 'pending' AND expires_at <= ?1",
                [now_sql],
            )?;
            let existing = conn
                .query_row(
                    "SELECT id, label, status, created_at, expires_at FROM enrollments
                     WHERE public_key = ?1",
                    [request.device.as_bytes().as_slice()],
                    read_row,
                )
                .optional()?;
            if let Some(row) = existing {
                return match row.status.as_str() {
                    "revoked" => Err(EnrollmentError::Revoked),
                    "active" => Err(EnrollmentError::AlreadyActive),
                    _ if row.label != request.label => Err(EnrollmentError::Conflict),
                    _ => view(&host, request.device, row, now),
                };
            }
            let pending: u32 = conn.query_row(
                "SELECT count(*) FROM enrollments WHERE status = 'pending'",
                [],
                |r| r.get(0),
            )?;
            if pending >= MAX_PENDING {
                return Err(EnrollmentError::Saturated);
            }
            let id = EnrollmentId::random(ids).map_err(|_| EnrollmentError::EntropyUnavailable)?;
            let expires_at = now_sql + PENDING_LIFETIME as i64;
            let inserted = conn.execute(
                "INSERT INTO enrollments (id, public_key, label, status, created_at, expires_at)
                 VALUES (?1, ?2, ?3, 'pending', ?4, ?5)",
                params![
                    id.as_bytes().as_slice(),
                    request.device.as_bytes().as_slice(),
                    request.label,
                    now_sql,
                    expires_at
                ],
            );
            match inserted.map_err(StoreError::from) {
                Ok(_) => {}
                Err(StoreError::Constraint) => return Err(EnrollmentError::IdCollision),
                Err(other) => return Err(other.into()),
            }
            let row = Row {
                id: *id.as_bytes(),
                label: request.label.clone(),
                status: "pending".into(),
                created_at: now_sql,
                expires_at: Some(expires_at),
            };
            view(&host, request.device, row, now)
        })
    }

    /// Status for the device that holds the enrollment's key. Any other key gets
    /// [`EnrollmentError::NotFound`], exactly as for an unknown ID.
    pub fn device_enrollment_status(
        &self,
        query: &VerifiedStatusQuery,
        now: u64,
    ) -> Result<EnrollmentView, EnrollmentError> {
        if query.host != self.host {
            return Err(EnrollmentError::WrongHost);
        }
        let (device, row) = find(self.reader(), &query.enrollment)?;
        if device != query.device {
            return Err(EnrollmentError::NotFound);
        }
        view(&self.host, device, row, now)
    }

    /// Status for an authenticated owner.
    pub fn owner_enrollment_status(
        &self,
        _owner: &VerifiedOwner,
        id: &EnrollmentId,
        now: u64,
    ) -> Result<EnrollmentView, EnrollmentError> {
        let (device, row) = find(self.reader(), id)?;
        view(&self.host, device, row, now)
    }
}

fn find(conn: &Connection, id: &EnrollmentId) -> Result<(PublicKey, Row), EnrollmentError> {
    let found = conn
        .query_row(
            "SELECT id, label, status, created_at, expires_at, public_key FROM enrollments
             WHERE id = ?1",
            [id.as_bytes().as_slice()],
            |r| Ok((read_row(r)?, r.get::<_, Vec<u8>>(5)?)),
        )
        .optional()?;
    let (row, key) = found.ok_or(EnrollmentError::NotFound)?;
    let key = PublicKey::from_slice(&key).map_err(|_| StoreError::Database)?;
    Ok((key, row))
}

fn read_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    Ok(Row {
        id: r.get(0)?,
        label: r.get(1)?,
        status: r.get(2)?,
        created_at: r.get(3)?,
        expires_at: r.get(4)?,
    })
}

fn view(
    host: &PublicKey,
    device: PublicKey,
    row: Row,
    now: u64,
) -> Result<EnrollmentView, EnrollmentError> {
    let corrupt = || EnrollmentError::Store(StoreError::Database);
    let status = match (row.status.as_str(), row.expires_at) {
        ("pending", Some(at)) => {
            let at = u64::try_from(at).map_err(|_| corrupt())?;
            if now < at {
                EnrollmentStatus::Pending { expires_at: at }
            } else {
                EnrollmentStatus::Expired
            }
        }
        ("active", None) => EnrollmentStatus::Active,
        ("revoked", None) => EnrollmentStatus::Revoked,
        _ => return Err(corrupt()),
    };
    Ok(EnrollmentView {
        id: EnrollmentId(row.id),
        label: row.label,
        phrase: verification_phrase(host, &device),
        device,
        status,
        created_at: u64::try_from(row.created_at).map_err(|_| corrupt())?,
    })
}

fn sql_time(now: u64) -> Result<i64, EnrollmentError> {
    i64::try_from(now)
        .ok()
        .filter(|t| t.checked_add(PENDING_LIFETIME as i64).is_some())
        .ok_or(EnrollmentError::Store(StoreError::Constraint))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{Clock, HostIdentity, enrollment_request_message};
    use ed25519_dalek::{Signer, SigningKey};
    use zeroize::Zeroizing;

    struct Counter(u8);
    impl Entropy for Counter {
        fn fill(&mut self, buf: &mut [u8]) -> Result<(), crate::identity::EntropyUnavailable> {
            self.0 += 1;
            buf.fill(self.0);
            Ok(())
        }
    }
    struct At(u64);
    impl Clock for At {
        fn now(&self) -> u64 {
            self.0
        }
    }

    #[test]
    fn owner_sees_any_enrollment_without_a_device_proof() {
        let dir = std::env::temp_dir().join(format!("bh-owner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let host = HostIdentity::from_seed(&Zeroizing::new([9; 32])).unwrap();
        let mut store = Store::open(
            &dir.join("db"),
            &host.public_key(),
            std::time::Duration::from_millis(50),
        )
        .unwrap();
        let device = SigningKey::from_bytes(&[3; 32]);
        let device_key = PublicKey::from_slice(device.verifying_key().as_bytes()).unwrap();
        let clock = At(1_000);
        let message =
            enrollment_request_message(&host.public_key(), &device_key, "laptop", clock.now());
        let request = VerifiedEnrollmentRequest::verify(
            &host.public_key(),
            device_key.as_bytes(),
            "laptop",
            clock.now(),
            &device.sign(&message).to_bytes(),
            clock.now(),
        )
        .unwrap();
        let created = store
            .request_enrollment(&request, clock.now(), &mut Counter(0))
            .unwrap();
        let owner = VerifiedOwner::after_owner_verification();
        assert_eq!(
            store.owner_enrollment_status(&owner, &created.id, clock.now()),
            Ok(created.clone())
        );
        assert_eq!(
            store
                .owner_enrollment_status(&owner, &created.id, clock.now() + PENDING_LIFETIME)
                .unwrap()
                .status,
            EnrollmentStatus::Expired
        );
        assert_eq!(
            store.owner_enrollment_status(&owner, &EnrollmentId([0; 16]), clock.now()),
            Err(EnrollmentError::NotFound)
        );
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
