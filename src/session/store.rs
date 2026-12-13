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
    ///
    /// A pending enrollment is `NotActive` before its approval deadline and `Expired`
    /// at or after it (`now` in Unix seconds), matching `approve_device`.
    pub fn issue_session(
        &mut self,
        enrollment: &EnrollmentId,
        device: &PublicKey,
        now: u64,
    ) -> Result<SessionIssue, PolicyError> {
        self.transaction(|tx| {
            let revision = match check_enrollment_active(tx, enrollment, device) {
                Err(PolicyError::NotActive) => {
                    let expires_at: Option<i64> = tx.connection().query_row(
                        "SELECT expires_at FROM enrollments WHERE id = ?1",
                        [enrollment.as_bytes().as_slice()],
                        |r| r.get(0),
                    )?;
                    let still_open = expires_at
                        .and_then(|at| u64::try_from(at).ok())
                        .is_some_and(|at| now < at);
                    return Err(if still_open {
                        PolicyError::NotActive
                    } else {
                        PolicyError::Expired
                    });
                }
                other => other?,
            };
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
