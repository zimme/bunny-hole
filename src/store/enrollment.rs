//! Pending device enrollment. Admission is bounded, a key has at most one
//! enrollment, and no route authority is ever issued here: an enrollment carries no
//! grants until an authenticated owner approves it (A03/A04).
//!
//! Transitions: pending → active (owner approval before the deadline), pending or
//! active → revoked (owner). Revocation is terminal and durable: the key is also
//! written to the append-only `revoked_keys` table, which the schema checks on every
//! insert. SQL cannot read a trusted clock, so the deadline check for approval lives
//! in the store method; the schema keeps `expires_at` immutable and only lets pending
//! rows be deleted. Owner approval and revocation go only through a verified owner
//! command in [`crate::policy`] (`Store::approve_device`, `Store::revoke_device`),
//! which rechecks subject, revision and signer in the mutating transaction.
//!
//! Residual risk for A04/A07: the pending cap ([`MAX_PENDING`]) is global. Anyone
//! holding fresh keys can fill it with signed requests and deny new enrollments for
//! up to [`PENDING_LIFETIME`]. Add a per-source admission rate limit at the listener
//! and an owner action that clears the pending queue.

use std::fmt;

use rusqlite::{Connection, OptionalExtension, params};

use crate::identity::{
    EnrollmentId, Entropy, PublicKey, VerificationPhrase, VerifiedEnrollmentRequest,
    VerifiedStatusQuery, verification_phrase,
};
use crate::owner::VerifiedOwner;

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
    pub revision: u64,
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
    /// The pending deadline passed; the device must request enrollment again.
    Expired,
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
    revision: i64,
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
        self.admit_enrollment(request, now, ids)
            .map(|(view, _)| view)
    }

    /// The HTTP creation status is decided in the same transaction as the insert.
    pub(crate) fn admit_enrollment(
        &mut self,
        request: &VerifiedEnrollmentRequest,
        now: u64,
        ids: &mut dyn Entropy,
    ) -> Result<(EnrollmentView, bool), EnrollmentError> {
        if request.host != self.host {
            return Err(EnrollmentError::WrongHost);
        }
        let now_sql = sql_time(now)?;
        let host = self.host.clone();
        self.transaction(|tx| {
            let conn = tx.connection();
            conn.execute(
                "DELETE FROM enrollments WHERE status = 'pending' AND expires_at <= ?1",
                [now_sql],
            )?;
            let existing = conn
                .query_row(
                    "SELECT id, label, status, created_at, expires_at, revision FROM enrollments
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
                    _ => view(&host, request.device.clone(), row, now).map(|v| (v, false)),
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
                revision: 0,
            };
            view(&host, request.device.clone(), row, now).map(|v| (v, true))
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

    pub(crate) fn dashboard_enrollment(
        &self,
        session: &crate::owner::ReadSession,
        id: &EnrollmentId,
        now: u64,
    ) -> Result<EnrollmentView, EnrollmentError> {
        if now >= session.expires_at() {
            return Err(EnrollmentError::NotFound);
        }
        let (device, row) = find(self.reader(), id)?;
        view(&self.host, device, row, now)
    }

    pub(crate) fn dashboard_enrollments(
        &self,
        session: &crate::owner::ReadSession,
        now: u64,
        limit: usize,
    ) -> Result<Vec<EnrollmentView>, EnrollmentError> {
        if now >= session.expires_at() {
            return Err(EnrollmentError::NotFound);
        }
        let mut statement=self.reader().prepare("SELECT id,label,status,created_at,expires_at,revision,public_key FROM enrollments ORDER BY created_at DESC,id LIMIT ?1")?;
        let mut rows = statement.query([limit as i64])?;
        let mut result = Vec::new();
        while let Some(row) = rows.next()? {
            let device = PublicKey::from_slice(&row.get::<_, Vec<u8>>(6)?)
                .map_err(|_| StoreError::Database)?;
            result.push(view(&self.host, device, read_row(row)?, now)?);
        }
        Ok(result)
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

impl Store {
    /// Unit-test helper: pending → active, only before the deadline. Production
    /// approval is `Store::approve_device`, which requires a verified owner command.
    #[cfg(test)]
    pub(crate) fn approve_enrollment(
        &mut self,
        _owner: &VerifiedOwner,
        id: &EnrollmentId,
        now: u64,
    ) -> Result<EnrollmentView, EnrollmentError> {
        let host = self.host.clone();
        self.transaction(|tx| {
            let conn = tx.connection();
            let (device, row) = find(conn, id)?;
            match (row.status.as_str(), row.expires_at) {
                ("pending", Some(at)) if now < u64::try_from(at).unwrap_or(0) => {}
                ("pending", _) => return Err(EnrollmentError::Expired),
                ("active", _) => return Err(EnrollmentError::AlreadyActive),
                _ => return Err(EnrollmentError::Revoked),
            }
            conn.execute(
                "UPDATE enrollments SET status = 'active', expires_at = NULL,
                 revision = revision + 1 WHERE id = ?1 AND status = 'pending'",
                [id.as_bytes().as_slice()],
            )?;
            let (_, row) = find(conn, id)?;
            view(&host, device, row, now)
        })
    }

    /// Unit-test helper: terminal revocation; revoking a revoked enrollment is a
    /// no-op. Production revocation is `Store::revoke_device`.
    #[cfg(test)]
    pub(crate) fn revoke_enrollment(
        &mut self,
        _owner: &VerifiedOwner,
        id: &EnrollmentId,
        now: u64,
    ) -> Result<EnrollmentView, EnrollmentError> {
        let host = self.host.clone();
        self.transaction(|tx| {
            let conn = tx.connection();
            find(conn, id)?;
            conn.execute(
                "UPDATE enrollments SET status = 'revoked', expires_at = NULL,
                 revision = revision + 1 WHERE id = ?1 AND status <> 'revoked'",
                [id.as_bytes().as_slice()],
            )?;
            let (device, row) = find(conn, id)?;
            view(&host, device, row, now)
        })
    }
}

fn find(conn: &Connection, id: &EnrollmentId) -> Result<(PublicKey, Row), EnrollmentError> {
    let found = conn
        .query_row(
            "SELECT id, label, status, created_at, expires_at, revision, public_key FROM enrollments
             WHERE id = ?1",
            [id.as_bytes().as_slice()],
            |r| Ok((read_row(r)?, r.get::<_, Vec<u8>>(6)?)),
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
        revision: r.get(5)?,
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
        revision: u64::try_from(row.revision).map_err(|_| corrupt())?,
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
mod tests;
