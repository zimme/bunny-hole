//! Durable reservations and short renewable leases for approved routes (A06).
//!
//! This module owns only policy state. Runtime owners must fence their dispatch on
//! `dispatch_authorization`, confirm local binding and ingress before activation,
//! and acknowledge cleanup only after those resources are verifiably removed.

use rusqlite::{Connection, OptionalExtension, params};

use crate::identity::EnrollmentId;
use crate::policy::{Authorization, PolicyError, PublicBinding, RequestId, check_authorization};
use crate::session::SessionHandle;
use crate::store::Store;

/// A temporary route must be renewed before this interval elapses.
pub const LEASE_SECONDS: u64 = 60;
pub(crate) async fn lease_ended(mut deadline: tokio::sync::watch::Receiver<tokio::time::Instant>) {
    loop {
        let until = *deadline.borrow_and_update();
        tokio::select! {
            biased;
            changed = deadline.changed() => if changed.is_err() { return; },
            _ = tokio::time::sleep_until(until) => return,
        }
    }
}

/// A binding remains unavailable after cleanup to allow DNS, ingress and network
/// caches to expire before a later owner can reuse it.
pub const QUARANTINE_SECONDS: u64 = 10 * 60;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReservationState {
    Pending,
    Provisioning,
    Ready,
    Offline,
    Retiring,
    Failed,
}

impl ReservationState {
    fn parse(value: &str) -> Result<Self, PolicyError> {
        match value {
            "pending" => Ok(Self::Pending),
            "provisioning" => Ok(Self::Provisioning),
            "ready" => Ok(Self::Ready),
            "offline" => Ok(Self::Offline),
            "retiring" => Ok(Self::Retiring),
            "failed" => Ok(Self::Failed),
            _ => Err(PolicyError::Store(crate::store::StoreError::Database)),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Reservation {
    pub request: RequestId,
    pub public: PublicBinding,
    pub persistent: bool,
    pub state: ReservationState,
    pub session_generation: Option<u64>,
    pub lease_expires_at: Option<u64>,
    pub quarantine_until: Option<u64>,
}

impl Store {
    /// Hold an approved request's exact binding before provisioning begins. Existing
    /// reservations (including quarantined bindings) are never silently reused.
    pub fn reserve_route(
        &mut self,
        authorization: &Authorization,
        session: &SessionHandle,
        now: u64,
    ) -> Result<Reservation, PolicyError> {
        require_current(session, authorization)?;
        self.transaction(|tx| {
            let now = policy_now(tx.connection(), now)?;
            let current = check_authorization(tx, authorization, now)?;
            require_current(session, &current)?;
            let (protocol, hostname, port) = columns(current.public());
            tx.connection()
                .execute(
                    "INSERT INTO route_reservations (request, protocol, hostname, public_port,
                     persistent, state) VALUES (?1, ?2, ?3, ?4, ?5, 'pending')",
                    params![
                        current.request().as_bytes().as_slice(),
                        protocol,
                        hostname,
                        port,
                        current.persistent()
                    ],
                )
                .map_err(map_constraint)?;
            load_reservation(tx.connection(), current.request())
        })
    }

    /// Reserve a runtime binding, or recover the same durable reservation after
    /// failed activation or disconnection. Never reuse another request's row.
    pub(crate) fn reserve_runtime_route(
        &mut self,
        authorization: &Authorization,
        session: &SessionHandle,
        now: u64,
    ) -> Result<Reservation, PolicyError> {
        match self.reserve_route(authorization, session, now) {
            Err(PolicyError::BindingInUse) => {
                load_reservation(self.reader(), authorization.request())
            }
            result => result,
        }
    }

    /// The runtime starts with no authenticated sessions or installed listeners.
    pub(crate) fn recover_routes_offline(&mut self) -> Result<(), PolicyError> {
        self.transaction(|tx| {
            tx.connection().execute(
                "UPDATE route_reservations SET state = 'offline', session_generation = NULL,
                     local_bound = 0, ingress_verified = 0
                 WHERE state = 'ready'",
                [],
            )?;
            Ok(())
        })
    }

    /// Mark route provisioning in progress. This transition has no forwarding effect.
    pub fn begin_route_provisioning(
        &mut self,
        authorization: &Authorization,
        session: &SessionHandle,
        now: u64,
    ) -> Result<Reservation, PolicyError> {
        require_current(session, authorization)?;
        self.transaction(|tx| {
            let now = policy_now(tx.connection(), now)?;
            let current = check_authorization(tx, authorization, now)?;
            require_current(session, &current)?;
            let changed = tx.connection().execute(
                "UPDATE route_reservations SET state = 'provisioning'
                 WHERE request = ?1 AND state = 'pending'",
                [current.request().as_bytes().as_slice()],
            )?;
            if changed != 1 {
                return Err(PolicyError::AlreadyDecided);
            }
            load_reservation(tx.connection(), current.request())
        })
    }

    /// Install readiness only after the current runtime session, local binding and
    /// public ingress have been independently confirmed by their owning components.
    /// `session_generation` fences acknowledgements from replaced connectors.
    pub fn activate_route(
        &mut self,
        authorization: &Authorization,
        session: &SessionHandle,
        local_binding_confirmed: bool,
        ingress_verified: bool,
        now: u64,
    ) -> Result<Reservation, PolicyError> {
        require_current(session, authorization)?;
        let session_generation = session.generation().get();
        if session_generation == 0 || !local_binding_confirmed || !ingress_verified {
            return Err(PolicyError::NotActive);
        }
        let generation = sql_count(session_generation)?;
        self.transaction(|tx| {
            let now = policy_now(tx.connection(), now)?;
            let current = check_authorization(tx, authorization, now)?;
            require_current(session, &current)?;
            let expires = if current.persistent() {
                None
            } else {
                Some(sql_time(
                    now.checked_add(LEASE_SECONDS)
                        .ok_or(PolicyError::InvalidTime)?
                        .min(current.expires_at()),
                )?)
            };
            let changed = tx.connection().execute(
                "UPDATE route_reservations SET state = 'ready', session_generation = ?2,
                     local_bound = 1, ingress_verified = 1, lease_expires_at = ?3
                 WHERE request = ?1 AND state IN ('pending', 'provisioning', 'offline')
                   AND quarantine_until IS NULL",
                params![current.request().as_bytes().as_slice(), generation, expires],
            )?;
            if changed != 1 {
                return Err(PolicyError::AlreadyDecided);
            }
            load_reservation(tx.connection(), current.request())
        })
    }

    /// Renew a temporary route only before its old lease expires and only for the
    /// same session generation. Persistent routes still require current authorization.
    pub fn renew_route(
        &mut self,
        authorization: &Authorization,
        session: &SessionHandle,
        now: u64,
    ) -> Result<Reservation, PolicyError> {
        require_current(session, authorization)?;
        let session_generation = session.generation().get();
        let generation = sql_count(session_generation)?;
        self.transaction(|tx| {
            let now = policy_now(tx.connection(), now)?;
            let current = check_authorization(tx, authorization, now)?;
            require_current(session, &current)?;
            let row = load_reservation(tx.connection(), current.request())?;
            if row.state != ReservationState::Ready
                || row.session_generation != Some(session_generation)
            {
                return Err(PolicyError::NotActive);
            }
            if !current.persistent() && row.lease_expires_at.is_none_or(|until| now >= until) {
                return Err(PolicyError::Expired);
            }
            let expires = if current.persistent() {
                None
            } else {
                Some(sql_time(
                    now.checked_add(LEASE_SECONDS)
                        .ok_or(PolicyError::InvalidTime)?
                        .min(current.expires_at()),
                )?)
            };
            let changed = tx.connection().execute(
                "UPDATE route_reservations SET lease_expires_at = ?3
                 WHERE request = ?1 AND state = 'ready' AND session_generation = ?2",
                params![current.request().as_bytes().as_slice(), generation, expires],
            )?;
            if changed != 1 {
                return Err(PolicyError::NotActive);
            }
            load_reservation(tx.connection(), current.request())
        })
    }

    /// The only dispatch gate exposed by the store. Callers must also check their
    /// in-memory session handle is current immediately before opening the stream.
    pub fn dispatch_authorization(
        &mut self,
        authorization: &Authorization,
        session: &SessionHandle,
        now: u64,
    ) -> Result<Authorization, PolicyError> {
        require_current(session, authorization)?;
        let session_generation = session.generation().get();
        self.transaction(|tx| {
            let now = policy_now(tx.connection(), now)?;
            let current = check_authorization(tx, authorization, now)?;
            require_current(session, &current)?;
            let row = load_reservation(tx.connection(), current.request())?;
            if row.state != ReservationState::Ready
                || row.session_generation != Some(session_generation)
                || (!current.persistent() && row.lease_expires_at.is_none_or(|until| now >= until))
            {
                return Err(PolicyError::NotActive);
            }
            Ok(current)
        })
    }

    /// On startup or session replacement, remove readiness and make reservations
    /// offline. No persisted route becomes dispatchable after a process restart.
    pub fn take_routes_offline(
        &mut self,
        enrollment: &EnrollmentId,
        generation: Option<u64>,
    ) -> Result<usize, PolicyError> {
        let generation = generation.map(sql_count).transpose()?;
        self.transaction(|tx| {
            let changed = match generation {
                Some(generation) => tx.connection().execute(
                    "UPDATE route_reservations SET state = 'offline', session_generation = NULL,
                         local_bound = 0, ingress_verified = 0
                     WHERE state = 'ready' AND session_generation = ?1
                       AND request IN (SELECT id FROM route_requests WHERE enrollment = ?2)",
                    params![generation, enrollment.as_bytes().as_slice()],
                )?,
                None => tx.connection().execute(
                    "UPDATE route_reservations SET state = 'offline', session_generation = NULL,
                         local_bound = 0, ingress_verified = 0
                     WHERE state = 'ready'
                       AND request IN (SELECT id FROM route_requests WHERE enrollment = ?1)",
                    [enrollment.as_bytes().as_slice()],
                )?,
            };
            Ok(changed)
        })
    }

    pub fn route_reservations(&self) -> Result<Vec<Reservation>, PolicyError> {
        let mut stmt = self
            .reader()
            .prepare("SELECT request FROM route_reservations ORDER BY request")?;
        let rows = stmt.query_map([], |r| r.get::<_, [u8; 16]>(0))?;
        rows.map(|row| load_reservation(self.reader(), &RequestId(row?)))
            .collect()
    }

    /// Acknowledge cleanup only after the caller has verified that public ingress,
    /// connector state and origin resources are gone. The reservation then remains
    /// unavailable for the quarantine interval.
    pub fn complete_route_cleanup(
        &mut self,
        sequence: u64,
        now: u64,
        resources_removed: bool,
    ) -> Result<(), PolicyError> {
        if !resources_removed {
            return Err(PolicyError::CleanupUnverified);
        }
        let seq = sql_count(sequence)?;
        self.transaction(|tx| {
            let conn = tx.connection();
            let now = policy_now(conn, now)?;
            let until = sql_time(
                now.checked_add(QUARANTINE_SECONDS)
                    .ok_or(PolicyError::InvalidTime)?,
            )?;
            let request: Option<Option<[u8; 16]>> = conn
                .query_row(
                    "SELECT request FROM policy_work WHERE seq = ?1 AND kind = 'cleanup'",
                    [seq],
                    |r| r.get(0),
                )
                .optional()?;
            let request = request.flatten().ok_or(PolicyError::NotFound)?;
            conn.execute(
                "UPDATE route_reservations SET state = 'retiring', session_generation = NULL,
                     local_bound = 0, ingress_verified = 0, lease_expires_at = NULL,
                     quarantine_until = ?2 WHERE request = ?1",
                params![request.as_slice(), until],
            )?;
            conn.execute("DELETE FROM policy_work WHERE seq = ?1", [seq])?;
            Ok(())
        })
    }
}

/// Called from the policy transaction's clock sweep. Expired temporary leases are
/// fenced offline; normal request expiry queues cleanup in the same sweep. Quarantined
/// rows are deleted only after cleanup has already been acknowledged.
pub(crate) fn sweep_reservations(conn: &Connection, now: i64) -> Result<(), PolicyError> {
    conn.execute(
        "UPDATE route_requests SET status = 'released' WHERE status = 'approved'
         AND id IN (SELECT request FROM route_reservations WHERE persistent = 0
                    AND state IN ('ready', 'offline') AND lease_expires_at <= ?1)",
        [now],
    )?;
    conn.execute(
        "UPDATE route_reservations SET state = 'offline', session_generation = NULL,
             local_bound = 0, ingress_verified = 0, lease_expires_at = NULL
         WHERE state IN ('ready', 'offline') AND persistent = 0 AND lease_expires_at <= ?1",
        [now],
    )?;
    conn.execute(
        "DELETE FROM route_reservations WHERE state = 'retiring' AND quarantine_until <= ?1",
        [now],
    )?;
    Ok(())
}

pub(crate) fn load_reservation(
    conn: &Connection,
    request: &RequestId,
) -> Result<Reservation, PolicyError> {
    let row = conn
        .query_row(
            "SELECT protocol, hostname, public_port, persistent, state, session_generation,
             lease_expires_at, quarantine_until FROM route_reservations WHERE request = ?1",
            [request.as_bytes().as_slice()],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<u16>>(2)?,
                    r.get::<_, bool>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                ))
            },
        )
        .optional()?
        .ok_or(PolicyError::NotFound)?;
    let (protocol, hostname, port, persistent, state, generation, lease, quarantine) = row;
    let public = match protocol.as_str() {
        "http" => PublicBinding::Http(crate::policy::Hostname::parse(
            &hostname.ok_or(PolicyError::NotFound)?,
        )?),
        "tcp" => PublicBinding::Tcp(
            std::num::NonZeroU16::new(port.ok_or(PolicyError::NotFound)?)
                .ok_or(PolicyError::NotFound)?,
        ),
        "udp" => PublicBinding::Udp(
            std::num::NonZeroU16::new(port.ok_or(PolicyError::NotFound)?)
                .ok_or(PolicyError::NotFound)?,
        ),
        _ => return Err(PolicyError::NotFound),
    };
    Ok(Reservation {
        request: *request,
        public,
        persistent,
        state: ReservationState::parse(&state)?,
        session_generation: generation.map(from_sql).transpose()?,
        lease_expires_at: lease.map(from_sql).transpose()?,
        quarantine_until: quarantine.map(from_sql).transpose()?,
    })
}

fn columns(binding: &PublicBinding) -> (&'static str, Option<&str>, Option<u16>) {
    match binding {
        PublicBinding::Http(name) => ("http", Some(name.as_str()), None),
        PublicBinding::Tcp(port) => ("tcp", None, Some(port.get())),
        PublicBinding::Udp(port) => ("udp", None, Some(port.get())),
    }
}

fn require_current(
    session: &SessionHandle,
    authorization: &Authorization,
) -> Result<(), PolicyError> {
    if session.enrollment() != authorization.enrollment() || !session.is_current() {
        return Err(PolicyError::NotActive);
    }
    Ok(())
}

/// Apply the durable policy high-water mark to every lease and cleanup deadline.
fn policy_now(conn: &Connection, now: u64) -> Result<u64, PolicyError> {
    crate::policy::begin_policy_write(conn, sql_time(now)?)?;
    let high: i64 = conn.query_row(
        "SELECT high_water FROM policy_clock WHERE singleton = 1",
        [],
        |row| row.get(0),
    )?;
    Ok(from_sql(high)?.max(now))
}

fn sql_time(value: u64) -> Result<i64, PolicyError> {
    i64::try_from(value).map_err(|_| PolicyError::InvalidTime)
}
fn sql_count(value: u64) -> Result<i64, PolicyError> {
    i64::try_from(value).map_err(|_| PolicyError::InvalidTime)
}
fn from_sql(value: i64) -> Result<u64, PolicyError> {
    u64::try_from(value).map_err(|_| PolicyError::InvalidTime)
}

fn map_constraint(error: rusqlite::Error) -> PolicyError {
    if matches!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::ConstraintViolation)
    ) {
        PolicyError::BindingInUse
    } else {
        PolicyError::Store(crate::store::StoreError::from(error))
    }
}
