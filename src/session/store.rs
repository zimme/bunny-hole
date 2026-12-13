//! Session issuance in the durable store: the final active-device check and the next
//! generation, in one transaction.

use crate::identity::{EnrollmentId, PublicKey};
use crate::policy::{PolicyError, check_enrollment_active};
use crate::store::{Store, StoreError};
use crate::transport::Generation;

/// What one issuance transaction decided.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionIssue {
    /// Strictly greater than every generation issued before, across restarts.
    pub generation: Generation,
    /// Enrollment policy revision at issuance.
    pub revision: u64,
}

impl Store {
    /// Recheck that `enrollment` is active and held by `device` (the key the handshake
    /// just authenticated) and take the next session generation, atomically. A
    /// revocation committed before this transaction wins; one committed after it queues
    /// `Disconnect` work for the session it issued.
    pub fn issue_session(
        &mut self,
        enrollment: &EnrollmentId,
        device: &PublicKey,
    ) -> Result<SessionIssue, PolicyError> {
        self.transaction(|tx| {
            let revision = check_enrollment_active(tx, enrollment, device)?;
            let next: i64 = tx.connection().query_row(
                "INSERT INTO session_generation (singleton, high_water) VALUES (1, 1)
                 ON CONFLICT (singleton) DO UPDATE SET high_water = high_water + 1
                 RETURNING high_water",
                [],
                |r| r.get(0),
            )?;
            let generation = u64::try_from(next)
                .ok()
                .and_then(|g| Generation::new(g).ok())
                .ok_or(PolicyError::Store(StoreError::Database))?;
            Ok(SessionIssue {
                generation,
                revision,
            })
        })
    }
}
