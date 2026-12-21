//! Store-backed grant and route request transitions. Every mutation is one
//! `IMMEDIATE` transaction: expire what time has ended, recheck the owner command or
//! device binding against current state, write, advance the revision, audit. Schema
//! triggers cascade revocation and queue work in the same transaction.

mod grants;
mod queries;
mod requests;

use requests::{RawRequest, load_request};
#[cfg(test)]
use requests::{grant_refusal, insert_request};

use rusqlite::{Connection, OptionalExtension, params};

use super::{Authorization, DECISION_VERSION, PolicyError, RequestId, RequestStatus};
use crate::identity::{EnrollmentId, PublicKey, verification_phrase};
use crate::owner::{CommandSigner, ObjectDigest, OwnerAction, OwnerError, VerifiedOwnerCommand};
use crate::store::{EnrollmentStatus, EnrollmentView, StoreError, Tx};

/// Policy audit records older than this are removed on the next audit write.
pub const AUDIT_RETENTION: u64 = 90 * 24 * 60 * 60;
/// Device-originated audit events kept per enrollment; owner events are never removed
/// by count, so no device can push owner history or another device's events out.
pub const MAX_DEVICE_AUDIT: i64 = 1_000;
/// Ended route requests kept per enrollment; older ended rows (other than those
/// with pending cleanup work) are purged when a new request is made. Operation IDs are therefore remembered only while their request
/// is open, is among the newest ended requests, or ended within [`AUDIT_RETENTION`];
/// after that the same operation ID makes a new request.
pub const MAX_RETAINED_REQUESTS: i64 = 256;
/// Pending cleanup items per enrollment before new requests are refused with
/// [`PolicyError::QuotaExceeded`] (back-pressure on A06).
pub const MAX_PENDING_CLEANUP: i64 = 64;
/// Largest forward step of the trusted clock a policy write accepts over the durable
/// high-water mark. A larger step needs [`Store::advance_policy_clock`] by the owner.
pub const MAX_CLOCK_JUMP: u64 = 30 * 24 * 60 * 60;

/// The status predicate of a current authorization: the request is approved, its
/// grant active and its enrollment active. One constant so the mutation witness in
/// `scripts/check-rust.sh` targets exactly this control.
const AUTHORIZED: &str = "r.status = 'approved' AND g.status = 'active' AND e.status = 'active'";

const PRUNE_DEVICE_AUDIT: &str = "DELETE FROM policy_audit WHERE actor = 'device'
       AND enrollment = ?2 AND seq <= (
       SELECT seq FROM policy_audit WHERE actor = 'device' AND enrollment = ?2
       ORDER BY seq DESC LIMIT 1 OFFSET ?1)";

/// Keeps the newest [`MAX_RETAINED_REQUESTS`] ended requests of one enrollment.
const PRUNE_ENDED_REQUESTS: &str = "DELETE FROM route_requests WHERE id IN (
       SELECT id FROM route_requests WHERE enrollment = ?1
       AND status IN ('expired', 'revoked', 'released')
       AND id NOT IN (SELECT request FROM policy_work WHERE kind = 'cleanup')
       AND id NOT IN (SELECT request FROM route_reservations)
       ORDER BY created_at DESC, id DESC LIMIT -1 OFFSET ?2)";

const GRANT_COLUMNS: &str = "id, enrollment, revision, status, protocol, hostname, port_low,
     port_high, consent, private_network, persistent, max_lifetime, quota, created_at,
     expires_at, dynamic_http";

const REQUEST_COLUMNS: &str = "r.id, r.digest, r.enrollment, r.grant_id, r.operation, r.intent,
     r.policy_revision, r.protocol, r.hostname, r.public_port, r.scheme, r.address, r.port,
     r.server_name, r.trust_root, r.private_network, r.persistent, r.lifetime, r.status,
     r.created_at, r.confirm_by, r.expires_at, r.denied";

const OPEN: &str = "('awaiting', 'approved')";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkKind {
    /// End the enrollment's live session (A05).
    Disconnect,
    /// Fence and tear down one route's runtime and provisioned resources (A06).
    Cleanup,
}

/// Durable work queued in the transaction that ended authorization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkItem {
    pub seq: u64,
    pub kind: WorkKind,
    pub enrollment: EnrollmentId,
    pub request: Option<RequestId>,
    /// Enrollment revision when the work was queued.
    pub revision: u64,
}

/// One policy audit event: event name, actor kind, opaque IDs, digest and revision.
/// Never a destination, name, signature or token.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyAuditRecord {
    pub at: u64,
    pub event: String,
    pub actor: String,
    pub enrollment: EnrollmentId,
    pub subject: Option<ObjectDigest>,
    pub revision: u64,
}

struct Enrollment {
    id: EnrollmentId,
    device: PublicKey,
    label: String,
    status: String,
    created_at: u64,
    expires_at: Option<u64>,
    revision: u64,
}

impl Enrollment {
    /// The same digest A03 binds an `ApproveEnrollment` or `RevokeEnrollment` proof to.
    fn digest(&self, host: &PublicKey) -> ObjectDigest {
        ObjectDigest::enrollment(&EnrollmentView {
            id: self.id,
            label: self.label.clone(),
            device: self.device.clone(),
            phrase: verification_phrase(host, &self.device),
            status: EnrollmentStatus::Active,
            created_at: self.created_at,
            revision: self.revision,
        })
    }
}

// Called only after checking the signed command and validating the scope
// in the surrounding enrollment or standalone grant operation.

/// Recheck a decision inside the caller's own transaction, immediately before an
/// effect (session issuance, provisioning callback, dispatch install). Returns the
/// freshly read decision, which the caller must act on. Fails once the request, its
/// grant or its enrollment has left service, the route expired, or the presented
/// decision's terms differ from the stored ones.
pub fn check_authorization(
    tx: &Tx<'_>,
    authorization: &Authorization,
    now: u64,
) -> Result<Authorization, PolicyError> {
    let current = current_authorization(tx.connection(), &authorization.request, now)?;
    if !current.same_terms(authorization) {
        return Err(PolicyError::WrongSubject);
    }
    Ok(current)
}

/// For A05 session issuance, inside its own transaction: the enrollment is active
/// and held by `device`. Returns the current enrollment revision.
pub fn check_enrollment_active(
    tx: &Tx<'_>,
    enrollment: &EnrollmentId,
    device: &PublicKey,
) -> Result<u64, PolicyError> {
    let e = device_enrollment(tx.connection(), device, enrollment)?;
    match e.status.as_str() {
        "active" => Ok(e.revision),
        "revoked" => Err(PolicyError::Revoked),
        _ => Err(PolicyError::NotActive),
    }
}

// ---- Command checks ----

/// The single owner-command gate: action, signer still active, exact subject and
/// current revision, all read inside the mutating transaction.
fn authorize(
    tx: &Tx<'_>,
    command: &VerifiedOwnerCommand,
    action: OwnerAction,
    subject: &ObjectDigest,
    revision: u64,
) -> Result<(), PolicyError> {
    if command.action() != action {
        return Err(PolicyError::WrongAction);
    }
    if !command.signer_is_active(tx).map_err(owner_error)? {
        return Err(PolicyError::SignerRevoked);
    }
    if command.subject() != subject {
        return Err(PolicyError::WrongSubject);
    }
    if command.expected_revision() != revision {
        return Err(PolicyError::StaleRevision);
    }
    Ok(())
}

fn owner_error(error: OwnerError) -> PolicyError {
    match error {
        OwnerError::Store(e) => PolicyError::Store(e),
        _ => corrupt(),
    }
}

fn advance(conn: &Connection, enrollment: &EnrollmentId) -> Result<(), PolicyError> {
    conn.execute(
        "UPDATE enrollments SET revision = revision + 1 WHERE id = ?1",
        [enrollment.as_bytes().as_slice()],
    )?;
    Ok(())
}

/// Start every policy write: check the clock against its durable high-water mark,
/// end what time has ended, and purge past retention. Purges are measured from the
/// previous high-water mark, never from a reading that just jumped ahead.
/// Terminal states never come back, so a clock that moves backwards revives nothing.
pub(crate) fn begin(conn: &Connection, now: i64) -> Result<(), PolicyError> {
    let high: Option<i64> = conn
        .query_row("SELECT high_water FROM policy_clock", [], |r| r.get(0))
        .optional()?;
    let basis = match high {
        None => {
            conn.execute(
                "INSERT INTO policy_clock (singleton, high_water) VALUES (1, ?1)",
                [now],
            )?;
            now
        }
        Some(high) => {
            if now > high.saturating_add(MAX_CLOCK_JUMP as i64) {
                return Err(PolicyError::ClockJump);
            }
            if now > high {
                conn.execute("UPDATE policy_clock SET high_water = ?1", [now])?;
            }
            high.min(now)
        }
    };
    sweep(conn, now)?;
    crate::routes::sweep_reservations(conn, now)?;
    let cutoff = basis.saturating_sub(AUDIT_RETENTION as i64);
    conn.execute(
        "DELETE FROM route_requests WHERE status IN ('expired', 'revoked', 'released')
         AND expires_at < ?1
         AND id NOT IN (SELECT request FROM policy_work WHERE kind = 'cleanup')
         AND id NOT IN (SELECT request FROM route_reservations)",
        [cutoff],
    )?;
    conn.execute("DELETE FROM policy_audit WHERE at < ?1", [cutoff])?;
    Ok(())
}

/// End what time has ended. Idempotent.
fn sweep(conn: &Connection, now: i64) -> Result<(), PolicyError> {
    conn.execute(
        "UPDATE grants SET status = 'expired',
             ended_revision = (SELECT revision FROM enrollments WHERE id = grants.enrollment)
         WHERE status = 'active' AND expires_at <= ?1",
        [now],
    )?;
    conn.execute(
        &format!(
            "UPDATE route_requests SET status = 'expired' WHERE status IN {OPEN}
             AND (expires_at <= ?1 OR (status = 'awaiting' AND confirm_by <= ?1))"
        ),
        [now],
    )?;
    Ok(())
}

fn current_authorization(
    conn: &Connection,
    request: &RequestId,
    now: u64,
) -> Result<Authorization, PolicyError> {
    let row = conn
        .query_row(
            &format!(
                "SELECT {REQUEST_COLUMNS}, e.revision, g.expires_at FROM route_requests r
                 JOIN grants g ON g.id = r.grant_id
                 JOIN enrollments e ON e.id = r.enrollment
                 WHERE r.id = ?1 AND {AUTHORIZED}"
            ),
            [request.as_bytes().as_slice()],
            |r| {
                Ok((
                    RawRequest::read(r)?,
                    r.get::<_, i64>(23)?,
                    r.get::<_, i64>(24)?,
                ))
            },
        )
        .optional()?;
    let Some((raw, revision, grant_expires)) = row else {
        let view = load_request(conn, request, now)?;
        return Err(match view.status {
            RequestStatus::Revoked => PolicyError::Revoked,
            RequestStatus::Expired => PolicyError::Expired,
            RequestStatus::Released | RequestStatus::Denied => PolicyError::AlreadyDecided,
            RequestStatus::Awaiting | RequestStatus::Approved => PolicyError::NotActive,
        });
    };
    let view = raw.view(now)?;
    if now >= view.expires_at || now >= from_sql(grant_expires)? {
        return Err(PolicyError::Expired);
    }
    Ok(Authorization {
        version: DECISION_VERSION,
        request: view.id,
        digest: view.digest,
        enrollment: view.enrollment,
        grant: view.grant,
        policy_revision: from_sql(revision)?,
        public: view.public,
        destination: view.destination,
        persistent: view.persistent,
        expires_at: view.expires_at,
    })
}

// ---- Enrollment rows ----

fn load_enrollment(conn: &Connection, id: &EnrollmentId) -> Result<Enrollment, PolicyError> {
    let row = conn
        .query_row(
            "SELECT public_key, label, status, created_at, expires_at, revision
             FROM enrollments WHERE id = ?1",
            [id.as_bytes().as_slice()],
            |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            },
        )
        .optional()?;
    let (key, label, status, created_at, expires_at, revision) =
        row.ok_or(PolicyError::NotFound)?;
    Ok(Enrollment {
        id: *id,
        device: PublicKey::from_slice(&key).map_err(|_| corrupt())?,
        label,
        status,
        created_at: from_sql(created_at)?,
        expires_at: expires_at.map(from_sql).transpose()?,
        revision: from_sql(revision)?,
    })
}

/// The enrollment, only for the key that holds it. Any other key sees `NotFound`.
fn device_enrollment(
    conn: &Connection,
    device: &PublicKey,
    id: &EnrollmentId,
) -> Result<Enrollment, PolicyError> {
    let e = load_enrollment(conn, id)?;
    if e.device != *device {
        return Err(PolicyError::NotFound);
    }
    Ok(e)
}

// ---- Grant rows ----

fn owner_audit(
    conn: &Connection,
    now: u64,
    event: &str,
    command: &VerifiedOwnerCommand,
    enrollment: &EnrollmentId,
    subject: Option<&ObjectDigest>,
    revision: u64,
) -> Result<(), PolicyError> {
    let actor = match command.signer() {
        CommandSigner::OwnerKey => "owner-key",
        CommandSigner::Passkey(_) => "passkey",
    };
    audit(
        conn,
        now,
        event,
        actor,
        enrollment,
        subject.or(Some(command.subject())),
        revision,
    )
}

fn device_audit(
    conn: &Connection,
    now: u64,
    event: &str,
    enrollment: &EnrollmentId,
    subject: Option<&ObjectDigest>,
    revision: u64,
) -> Result<(), PolicyError> {
    audit(conn, now, event, "device", enrollment, subject, revision)?;
    conn.execute(
        PRUNE_DEVICE_AUDIT,
        params![MAX_DEVICE_AUDIT, enrollment.as_bytes().as_slice()],
    )?;
    Ok(())
}

fn audit(
    conn: &Connection,
    now: u64,
    event: &str,
    actor: &str,
    enrollment: &EnrollmentId,
    subject: Option<&ObjectDigest>,
    revision: u64,
) -> Result<(), PolicyError> {
    conn.execute(
        "INSERT INTO policy_audit (at, event, actor, enrollment, subject, revision)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            sql_time(now)?,
            event,
            actor,
            enrollment.as_bytes().as_slice(),
            subject.map(|s| s.as_bytes().to_vec()),
            sql_count(revision)?,
        ],
    )?;
    Ok(())
}

// ---- Conversions ----

fn sql_time(t: u64) -> Result<i64, PolicyError> {
    i64::try_from(t)
        .ok()
        .filter(|t| *t <= i64::MAX / 4)
        .ok_or(PolicyError::InvalidTime)
}

fn sql_count(n: u64) -> Result<i64, PolicyError> {
    i64::try_from(n).map_err(|_| corrupt())
}

fn from_sql(t: i64) -> Result<u64, PolicyError> {
    u64::try_from(t).map_err(|_| corrupt())
}

fn corrupt() -> PolicyError {
    PolicyError::Store(StoreError::Database)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{Entropy, EntropyUnavailable};
    use crate::policy::{
        Destination, GrantId, GrantScope, MAX_GRANTS, OperationId, PortRange, PublicBinding,
        RouteRequestView,
    };
    use crate::store::open_host_state;
    use std::num::NonZeroU16;

    struct Fixed(u8);

    impl Entropy for Fixed {
        fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyUnavailable> {
            buf.fill(self.0);
            Ok(())
        }
    }

    const NOW: u64 = 1_800_000_000;

    /// A decision whose terms were altered after it was read never passes the
    /// in-transaction recheck, even though its request and digest are unchanged.
    #[test]
    fn a_substituted_decision_fails_the_recheck() {
        let dir = std::env::temp_dir().join(format!("carrothole-a04-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut state = open_host_state(
            &dir.join("state"),
            &mut Fixed(7),
            std::time::Duration::from_millis(100),
        )
        .unwrap();
        let enrollment = EnrollmentId([1; 16]);
        let grant = GrantId([2; 16]);
        let decision = state
            .store
            .transaction(|tx| {
                let conn = tx.connection();
                conn.execute(
                    "INSERT INTO enrollments (id, public_key, label, status, created_at)
                     VALUES (?1, ?2, 'unit', 'active', 1)",
                    params![
                        enrollment.as_bytes().as_slice(),
                        [3u8; crate::identity::PUBLIC_KEY_LEN].as_slice()
                    ],
                )?;
                conn.execute(
                    "INSERT INTO grants (id, enrollment, revision, status, protocol, port_low,
                         port_high, consent, private_network, persistent, max_lifetime, quota,
                         created_at, expires_at)
                     VALUES (?1, ?2, 1, 'active', 'tcp', 2222, 2222, 'automatic', 0, 0, 600, 1,
                         ?3, ?4)",
                    params![
                        grant.as_bytes().as_slice(),
                        enrollment.as_bytes().as_slice(),
                        NOW as i64,
                        (NOW + 1000) as i64
                    ],
                )?;
                let mut view = RouteRequestView {
                    id: RequestId([4; 16]),
                    digest: ObjectDigest([0; 32]),
                    enrollment,
                    grant,
                    operation: OperationId([5; 16]),
                    policy_revision: 0,
                    public: PublicBinding::Tcp(NonZeroU16::new(2222).unwrap()),
                    destination: Destination::Tcp("127.0.0.1:22".parse().unwrap()),
                    private_network: false,
                    persistent: false,
                    lifetime: 600,
                    status: RequestStatus::Approved,
                    created_at: NOW,
                    confirm_by: None,
                    expires_at: NOW + 600,
                };
                view.digest = view.compute_digest();
                insert_request(conn, &view, &ObjectDigest([6; 32]))?;
                current_authorization(conn, &view.id, NOW)
            })
            .unwrap();
        let fresh = state
            .store
            .transaction(|tx| check_authorization(tx, &decision, NOW + 1))
            .unwrap();
        assert_eq!(fresh, decision);
        let mut substituted = decision.clone();
        substituted.destination = Destination::Tcp("127.0.0.1:23".parse().unwrap());
        assert_eq!(
            state
                .store
                .transaction(|tx| check_authorization(tx, &substituted, NOW + 1)),
            Err(PolicyError::WrongSubject)
        );
        let mut longer = decision.clone();
        longer.expires_at += 1;
        assert_eq!(
            state
                .store
                .transaction(|tx| check_authorization(tx, &longer, NOW + 1)),
            Err(PolicyError::WrongSubject)
        );
        drop(state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A grant insert refused by a schema trigger reports the rule, not a collision.
    #[test]
    fn refused_grant_inserts_name_their_rule() {
        let dir =
            std::env::temp_dir().join(format!("carrothole-a04-refusal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut state = open_host_state(
            &dir.join("state"),
            &mut Fixed(8),
            std::time::Duration::from_millis(100),
        )
        .unwrap();
        let enrollment = EnrollmentId([1; 16]);
        let scope = GrantScope::Tcp(PortRange::new(9000, 9000).unwrap());
        let refusals = state
            .store
            .transaction(|tx| {
                let conn = tx.connection();
                conn.execute(
                    "INSERT INTO enrollments (id, public_key, label, status, created_at,
                         expires_at)
                     VALUES (?1, ?2, 'unit', 'pending', 1, 2)",
                    params![
                        enrollment.as_bytes().as_slice(),
                        [3u8; crate::identity::PUBLIC_KEY_LEN].as_slice()
                    ],
                )?;
                let pending = grant_refusal(conn, &enrollment, &scope)?;
                conn.execute(
                    "UPDATE enrollments SET status = 'active', expires_at = NULL, revision = 1
                     WHERE id = ?1",
                    [enrollment.as_bytes().as_slice()],
                )?;
                for n in 0..MAX_GRANTS as i64 {
                    conn.execute(
                        "INSERT INTO grants (id, enrollment, revision, status, protocol,
                             port_low, port_high, consent, private_network, persistent,
                             max_lifetime, quota, created_at, expires_at)
                         VALUES (randomblob(16), ?1, 1, 'active', 'tcp', ?2, ?2, 'automatic',
                             0, 0, 60, 1, 1, ?3)",
                        params![enrollment.as_bytes().as_slice(), 10_000 + n, NOW as i64],
                    )?;
                }
                let full = grant_refusal(conn, &enrollment, &scope)?;
                let overlap = grant_refusal(
                    conn,
                    &enrollment,
                    &GrantScope::Tcp(PortRange::new(10_000, 10_000).unwrap()),
                )?;
                Ok::<_, PolicyError>((pending, full, overlap))
            })
            .unwrap();
        assert_eq!(
            refusals,
            (
                PolicyError::NotActive,
                PolicyError::GrantLimit,
                PolicyError::Overlap
            )
        );
        drop(state);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
