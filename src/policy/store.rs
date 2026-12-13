//! Store-backed grant and route request transitions. Every mutation is one
//! `IMMEDIATE` transaction: expire what time has ended, recheck the owner command or
//! device binding against current state, write, advance the revision, audit. Schema
//! triggers cascade revocation and queue work in the same transaction.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU16;

use rusqlite::{Connection, OptionalExtension, params};

use super::{
    Authorization, CONFIRMATION_WINDOW, DECISION_VERSION, Destination, GrantId, GrantScope,
    GrantSpec, GrantStatus, GrantView, Hostname, MAX_GRANTS, OperationId, PolicyError, PortRange,
    Protocol, PublicBinding, PublicRequest, RequestId, RequestStatus, Reserved, RouteRequestView,
    RouteSpec, ServerName, TrustRoot, grant_digest,
};
use crate::Consent;
use crate::identity::{EnrollmentId, Entropy, PublicKey, verification_phrase};
use crate::owner::{
    CommandSigner, ObjectDigest, OwnerAction, OwnerError, VerifiedOwner, VerifiedOwnerCommand,
};
use crate::store::{EnrollmentStatus, EnrollmentView, Store, StoreError, Tx};

/// Policy audit records older than this are removed on the next audit write.
pub const AUDIT_RETENTION: u64 = 90 * 24 * 60 * 60;
/// Device-originated audit events kept by count; owner events are never removed by
/// count, so a device cannot push owner history out.
pub const MAX_DEVICE_AUDIT: i64 = 10_000;

/// The status predicate of a current authorization: the request is approved, its
/// grant active and its enrollment active. One constant so the mutation witness in
/// `scripts/check-rust.sh` targets exactly this control.
const AUTHORIZED: &str = "r.status = 'approved' AND g.status = 'active' AND e.status = 'active'";

const PRUNE_DEVICE_AUDIT: &str = "DELETE FROM policy_audit WHERE actor = 'device' AND seq <= (
       SELECT seq FROM policy_audit WHERE actor = 'device'
       ORDER BY seq DESC LIMIT 1 OFFSET ?1)";

const GRANT_COLUMNS: &str = "id, enrollment, revision, status, protocol, hostname, port_low,
     port_high, consent, private_network, persistent, max_lifetime, quota, created_at,
     expires_at";

const REQUEST_COLUMNS: &str = "r.id, r.digest, r.enrollment, r.grant_id, r.operation, r.intent,
     r.policy_revision, r.protocol, r.hostname, r.public_port, r.scheme, r.address, r.port,
     r.server_name, r.trust_root, r.private_network, r.persistent, r.lifetime, r.status,
     r.created_at, r.confirm_by, r.expires_at";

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
            device: self.device,
            phrase: verification_phrase(host, &self.device),
            status: EnrollmentStatus::Active,
            created_at: self.created_at,
        })
    }
}

impl Store {
    // ---- Owner commands ----

    /// Owner approval: pending → active before the deadline, with zero grants.
    /// Returns the new enrollment revision.
    pub fn approve_device(
        &mut self,
        command: VerifiedOwnerCommand,
        id: &EnrollmentId,
        now: u64,
    ) -> Result<u64, PolicyError> {
        let now_sql = sql_time(now)?;
        let host = *self.host_key();
        self.transaction(|tx| {
            let conn = tx.connection();
            sweep(conn, now_sql)?;
            let e = load_enrollment(conn, id)?;
            authorize(
                tx,
                &command,
                OwnerAction::ApproveEnrollment,
                &e.digest(&host),
                e.revision,
            )?;
            match (e.status.as_str(), e.expires_at) {
                ("pending", Some(at)) if now < at => {}
                ("pending", _) => return Err(PolicyError::Expired),
                ("active", _) => return Err(PolicyError::AlreadyActive),
                _ => return Err(PolicyError::Revoked),
            }
            conn.execute(
                "UPDATE enrollments SET status = 'active', expires_at = NULL,
                 revision = revision + 1 WHERE id = ?1 AND status = 'pending'",
                [id.as_bytes().as_slice()],
            )?;
            let revision = e.revision + 1;
            owner_audit(
                conn,
                now,
                "enrollment-approved",
                &command,
                id,
                None,
                revision,
            )?;
            Ok(revision)
        })
    }

    /// Owner revocation of a pending or active enrollment. Terminal. Every grant and
    /// open request ends and a disconnect is queued in this transaction.
    pub fn revoke_device(
        &mut self,
        command: VerifiedOwnerCommand,
        id: &EnrollmentId,
        now: u64,
    ) -> Result<u64, PolicyError> {
        let now_sql = sql_time(now)?;
        let host = *self.host_key();
        self.transaction(|tx| {
            let conn = tx.connection();
            sweep(conn, now_sql)?;
            let e = load_enrollment(conn, id)?;
            authorize(
                tx,
                &command,
                OwnerAction::RevokeEnrollment,
                &e.digest(&host),
                e.revision,
            )?;
            if e.status == "revoked" {
                return Err(PolicyError::Revoked);
            }
            conn.execute(
                "UPDATE enrollments SET status = 'revoked', expires_at = NULL,
                 revision = revision + 1 WHERE id = ?1 AND status <> 'revoked'",
                [id.as_bytes().as_slice()],
            )?;
            let revision = e.revision + 1;
            owner_audit(
                conn,
                now,
                "enrollment-revoked",
                &command,
                id,
                None,
                revision,
            )?;
            Ok(revision)
        })
    }

    /// Add one grant to an active enrollment. The command subject is
    /// [`GrantSpec::creation_digest`] and its revision the enrollment's current one.
    #[allow(clippy::too_many_arguments)]
    pub fn create_grant(
        &mut self,
        command: VerifiedOwnerCommand,
        enrollment: &EnrollmentId,
        spec: &GrantSpec,
        reserved: &Reserved,
        now: u64,
        ids: &mut dyn Entropy,
    ) -> Result<GrantView, PolicyError> {
        let now_sql = sql_time(now)?;
        spec.validate(reserved, now)?;
        self.transaction(|tx| {
            let conn = tx.connection();
            sweep(conn, now_sql)?;
            let e = load_enrollment(conn, enrollment)?;
            authorize(
                tx,
                &command,
                OwnerAction::ChangeGrant,
                &spec.creation_digest(enrollment),
                e.revision,
            )?;
            match e.status.as_str() {
                "active" => {}
                "revoked" => return Err(PolicyError::Revoked),
                _ => return Err(PolicyError::NotActive),
            }
            let active = active_grants(conn, None)?;
            if active.iter().any(|g| g.spec.scope.overlaps(&spec.scope)) {
                return Err(PolicyError::Overlap);
            }
            let held = active
                .iter()
                .filter(|g| g.enrollment == *enrollment)
                .count();
            if held >= MAX_GRANTS as usize {
                return Err(PolicyError::GrantLimit);
            }
            let id = GrantId::random(ids).map_err(|_| PolicyError::EntropyUnavailable)?;
            let revision = e.revision + 1;
            advance(conn, enrollment)?;
            let (protocol, hostname, low, high) = scope_columns(&spec.scope);
            let inserted = conn.execute(
                "INSERT INTO grants (id, enrollment, revision, status, protocol, hostname,
                     port_low, port_high, consent, private_network, persistent, max_lifetime,
                     quota, created_at, expires_at)
                 VALUES (?1, ?2, ?3, 'active', ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    id.as_bytes().as_slice(),
                    enrollment.as_bytes().as_slice(),
                    sql_count(revision)?,
                    protocol,
                    hostname,
                    low,
                    high,
                    super::consent_str(spec.consent),
                    spec.private_network,
                    spec.persistent,
                    sql_time(spec.max_lifetime)?,
                    spec.quota,
                    now_sql,
                    sql_time(spec.expires_at)?,
                ],
            );
            match inserted.map_err(StoreError::from) {
                Ok(_) => {}
                Err(StoreError::Constraint) => return Err(PolicyError::IdCollision),
                Err(other) => return Err(other.into()),
            }
            let view = load_grant(conn, &id)?;
            owner_audit(
                conn,
                now,
                "grant-created",
                &command,
                enrollment,
                Some(&view.digest),
                revision,
            )?;
            Ok(view)
        })
    }

    /// Revoke one grant. Its open requests end and approved ones queue cleanup.
    pub fn revoke_grant(
        &mut self,
        command: VerifiedOwnerCommand,
        grant: &GrantId,
        now: u64,
    ) -> Result<GrantView, PolicyError> {
        let now_sql = sql_time(now)?;
        self.transaction(|tx| {
            let conn = tx.connection();
            sweep(conn, now_sql)?;
            let view = load_grant(conn, grant)?;
            let e = load_enrollment(conn, &view.enrollment)?;
            authorize(
                tx,
                &command,
                OwnerAction::ChangeGrant,
                &view.digest,
                e.revision,
            )?;
            match view.status {
                GrantStatus::Active => {}
                GrantStatus::Expired => return Err(PolicyError::Expired),
                GrantStatus::Revoked => return Err(PolicyError::Revoked),
            }
            let revision = e.revision + 1;
            advance(conn, &view.enrollment)?;
            conn.execute(
                "UPDATE grants SET status = 'revoked', ended_revision = ?2
                 WHERE id = ?1 AND status = 'active'",
                params![grant.as_bytes().as_slice(), sql_count(revision)?],
            )?;
            owner_audit(
                conn,
                now,
                "grant-revoked",
                &command,
                &view.enrollment,
                Some(&view.digest),
                revision,
            )?;
            load_grant(conn, grant)
        })
    }

    /// Owner confirmation of exactly one awaiting request, named by its digest.
    pub fn confirm_route(
        &mut self,
        command: VerifiedOwnerCommand,
        request: &RequestId,
        now: u64,
    ) -> Result<Authorization, PolicyError> {
        let now_sql = sql_time(now)?;
        self.transaction(|tx| {
            let conn = tx.connection();
            sweep(conn, now_sql)?;
            let view = load_request(conn, request, now)?;
            let e = load_enrollment(conn, &view.enrollment)?;
            authorize(
                tx,
                &command,
                OwnerAction::ConfirmRequest,
                &view.digest,
                e.revision,
            )?;
            match e.status.as_str() {
                "active" => {}
                "revoked" => return Err(PolicyError::Revoked),
                _ => return Err(PolicyError::NotActive),
            }
            match view.status {
                RequestStatus::Awaiting => {}
                RequestStatus::Approved | RequestStatus::Released => {
                    return Err(PolicyError::AlreadyDecided);
                }
                RequestStatus::Expired => return Err(PolicyError::Expired),
                RequestStatus::Revoked => return Err(PolicyError::Revoked),
            }
            conn.execute(
                "UPDATE route_requests SET status = 'approved' WHERE id = ?1 AND status = 'awaiting'",
                [request.as_bytes().as_slice()],
            )?;
            let revision = e.revision + 1;
            advance(conn, &view.enrollment)?;
            owner_audit(
                conn,
                now,
                "route-confirmed",
                &command,
                &view.enrollment,
                Some(&view.digest),
                revision,
            )?;
            current_authorization(conn, request, now)
        })
    }

    // ---- Device requests ----

    /// A device asks for one exact route. `device` must be the key A05 authenticated
    /// for this session; a different key sees [`PolicyError::NotFound`]. A replay of
    /// the same operation returns the stored request; any changed field is a
    /// [`PolicyError::Conflict`].
    #[allow(clippy::too_many_arguments)]
    pub fn request_route(
        &mut self,
        device: &PublicKey,
        enrollment: &EnrollmentId,
        operation: &OperationId,
        spec: RouteSpec,
        reserved: &Reserved,
        now: u64,
        ids: &mut dyn Entropy,
    ) -> Result<RouteRequestView, PolicyError> {
        let now_sql = sql_time(now)?;
        let spec = spec.validate()?;
        let intent = spec.intent();
        self.transaction(|tx| {
            let conn = tx.connection();
            sweep(conn, now_sql)?;
            let e = device_enrollment(conn, device, enrollment)?;
            let replay = conn
                .query_row(
                    &format!(
                        "SELECT {REQUEST_COLUMNS} FROM route_requests r
                         WHERE r.enrollment = ?1 AND r.operation = ?2"
                    ),
                    params![
                        enrollment.as_bytes().as_slice(),
                        operation.as_bytes().as_slice()
                    ],
                    RawRequest::read,
                )
                .optional()?;
            if let Some(raw) = replay {
                if raw.intent != *intent.as_bytes() {
                    return Err(PolicyError::Conflict);
                }
                return raw.view(now);
            }
            match e.status.as_str() {
                "active" => {}
                "revoked" => return Err(PolicyError::Revoked),
                _ => return Err(PolicyError::NotActive),
            }
            let protocol = spec.public.protocol();
            let candidates: Vec<GrantView> = active_grants(conn, Some(enrollment))?
                .into_iter()
                .filter(|g| g.spec.scope.protocol() == protocol)
                .filter(|g| match (&spec.public, &g.spec.scope) {
                    (PublicRequest::Http(Some(name)), GrantScope::Http(granted)) => name == granted,
                    (PublicRequest::Tcp(Some(port)), GrantScope::Tcp(range))
                    | (PublicRequest::Udp(Some(port)), GrantScope::Udp(range)) => {
                        range.contains(*port)
                    }
                    _ => true,
                })
                .collect();
            let grant = match candidates.as_slice() {
                [] => return Err(PolicyError::NoGrant),
                [only] => only.clone(),
                _ => return Err(PolicyError::Ambiguous),
            };
            if spec.private_network && !grant.spec.private_network {
                return Err(PolicyError::PrivateNetworkNotGranted);
            }
            if spec.persistent && !grant.spec.persistent {
                return Err(PolicyError::PersistentNotGranted);
            }
            if spec.lifetime > grant.spec.max_lifetime {
                return Err(PolicyError::InvalidLifetime);
            }
            let open: u32 = conn.query_row(
                &format!(
                    "SELECT count(*) FROM route_requests WHERE grant_id = ?1 AND status IN {OPEN}"
                ),
                [grant.id.as_bytes().as_slice()],
                |r| r.get(0),
            )?;
            if open >= grant.spec.quota {
                return Err(PolicyError::QuotaExceeded);
            }
            let public = match (&spec.public, &grant.spec.scope) {
                (PublicRequest::Http(_), GrantScope::Http(name)) => {
                    if reserved.covers(&GrantScope::Http(name.clone())) {
                        return Err(PolicyError::Reserved);
                    }
                    if binding_in_use(conn, &PublicBinding::Http(name.clone()))? {
                        return Err(PolicyError::BindingInUse);
                    }
                    PublicBinding::Http(name.clone())
                }
                (PublicRequest::Tcp(Some(port)), _) | (PublicRequest::Udp(Some(port)), _) => {
                    if reserved.port(protocol, *port) {
                        return Err(PolicyError::Reserved);
                    }
                    let binding = port_binding(protocol, *port);
                    if binding_in_use(conn, &binding)? {
                        return Err(PolicyError::BindingInUse);
                    }
                    binding
                }
                (PublicRequest::Tcp(None), GrantScope::Tcp(range))
                | (PublicRequest::Udp(None), GrantScope::Udp(range)) => {
                    let port = allocate(conn, protocol, range, reserved, ids)?;
                    port_binding(protocol, port)
                }
                _ => return Err(PolicyError::NoGrant),
            };
            let expires_at = now
                .checked_add(spec.lifetime)
                .ok_or(PolicyError::InvalidTime)?
                .min(grant.spec.expires_at);
            let (status, confirm_by) = match grant.spec.consent {
                Consent::Automatic => (RequestStatus::Approved, None),
                Consent::Confirm => (
                    RequestStatus::Awaiting,
                    Some((now + CONFIRMATION_WINDOW).min(expires_at)),
                ),
            };
            let id = RequestId::random(ids).map_err(|_| PolicyError::EntropyUnavailable)?;
            let mut view = RouteRequestView {
                id,
                digest: ObjectDigest([0; 32]),
                enrollment: *enrollment,
                grant: grant.id,
                operation: *operation,
                policy_revision: e.revision,
                public,
                destination: spec.destination.clone(),
                private_network: spec.private_network,
                persistent: spec.persistent,
                lifetime: spec.lifetime,
                status,
                created_at: now,
                confirm_by,
                expires_at,
            };
            view.digest = view.compute_digest();
            insert_request(conn, &view, &intent)?;
            let event = match status {
                RequestStatus::Approved => "route-approved",
                _ => "route-requested",
            };
            device_audit(conn, now, event, enrollment, Some(&view.digest), e.revision)?;
            Ok(view)
        })
    }

    /// The device ends one of its own requests. Approved routes queue cleanup.
    pub fn release_route(
        &mut self,
        device: &PublicKey,
        enrollment: &EnrollmentId,
        request: &RequestId,
        now: u64,
    ) -> Result<RouteRequestView, PolicyError> {
        let now_sql = sql_time(now)?;
        self.transaction(|tx| {
            let conn = tx.connection();
            sweep(conn, now_sql)?;
            let e = device_enrollment(conn, device, enrollment)?;
            let view = load_request(conn, request, now)?;
            if view.enrollment != *enrollment {
                return Err(PolicyError::NotFound);
            }
            match view.status {
                RequestStatus::Awaiting | RequestStatus::Approved => {}
                RequestStatus::Released => return Err(PolicyError::AlreadyDecided),
                RequestStatus::Expired => return Err(PolicyError::Expired),
                RequestStatus::Revoked => return Err(PolicyError::Revoked),
            }
            conn.execute(
                "UPDATE route_requests SET status = 'released' WHERE id = ?1",
                [request.as_bytes().as_slice()],
            )?;
            device_audit(
                conn,
                now,
                "route-released",
                enrollment,
                Some(&view.digest),
                e.revision,
            )?;
            load_request(conn, request, now)
        })
    }

    /// The device's view of one of its own requests.
    pub fn device_route_request(
        &self,
        device: &PublicKey,
        enrollment: &EnrollmentId,
        request: &RequestId,
        now: u64,
    ) -> Result<RouteRequestView, PolicyError> {
        let conn = self.reader();
        device_enrollment(conn, device, enrollment)?;
        let view = load_request(conn, request, now)?;
        if view.enrollment != *enrollment {
            return Err(PolicyError::NotFound);
        }
        Ok(view)
    }

    // ---- Authorization decisions for A05 and A06 ----

    /// The current versioned decision for one request, or why there is none.
    pub fn authorization(
        &self,
        request: &RequestId,
        now: u64,
    ) -> Result<Authorization, PolicyError> {
        current_authorization(self.reader(), request, now)
    }

    // ---- Owner reads ----

    pub fn enrollment_revision(
        &self,
        _owner: &VerifiedOwner,
        id: &EnrollmentId,
    ) -> Result<u64, PolicyError> {
        Ok(load_enrollment(self.reader(), id)?.revision)
    }

    /// Every grant of an enrollment, oldest first. Grants past their expiry show as
    /// expired even before the next write sweeps them.
    pub fn grants(
        &self,
        _owner: &VerifiedOwner,
        enrollment: &EnrollmentId,
        now: u64,
    ) -> Result<Vec<GrantView>, PolicyError> {
        let conn = self.reader();
        let mut statement = conn.prepare(&format!(
            "SELECT {GRANT_COLUMNS} FROM grants WHERE enrollment = ?1 ORDER BY created_at, id"
        ))?;
        let rows = statement.query_map([enrollment.as_bytes().as_slice()], RawGrant::read)?;
        rows.map(|row| {
            let mut view = row?.view()?;
            if view.status == GrantStatus::Active && now >= view.spec.expires_at {
                view.status = GrantStatus::Expired;
            }
            Ok(view)
        })
        .collect()
    }

    pub fn route_requests(
        &self,
        _owner: &VerifiedOwner,
        enrollment: &EnrollmentId,
        now: u64,
    ) -> Result<Vec<RouteRequestView>, PolicyError> {
        let conn = self.reader();
        let mut statement = conn.prepare(&format!(
            "SELECT {REQUEST_COLUMNS} FROM route_requests r WHERE r.enrollment = ?1
             ORDER BY r.created_at, r.id"
        ))?;
        let rows = statement.query_map([enrollment.as_bytes().as_slice()], RawRequest::read)?;
        rows.map(|row| row?.view(now)).collect()
    }

    pub fn policy_audit(
        &self,
        _owner: &VerifiedOwner,
    ) -> Result<Vec<PolicyAuditRecord>, PolicyError> {
        let conn = self.reader();
        let mut statement = conn.prepare(
            "SELECT at, event, actor, enrollment, subject, revision FROM policy_audit ORDER BY seq",
        )?;
        let rows = statement.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, [u8; 16]>(3)?,
                r.get::<_, Option<[u8; 32]>>(4)?,
                r.get::<_, i64>(5)?,
            ))
        })?;
        rows.map(|row| {
            let (at, event, actor, enrollment, subject, revision) = row?;
            Ok(PolicyAuditRecord {
                at: from_sql(at)?,
                event,
                actor,
                enrollment: EnrollmentId(enrollment),
                subject: subject.map(ObjectDigest),
                revision: from_sql(revision)?,
            })
        })
        .collect()
    }

    // ---- Durable work ----

    /// Queued disconnect and cleanup work, oldest first.
    pub fn policy_work(&self) -> Result<Vec<WorkItem>, PolicyError> {
        let conn = self.reader();
        let mut statement = conn.prepare(
            "SELECT seq, kind, enrollment, request, revision FROM policy_work ORDER BY seq",
        )?;
        let rows = statement.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, [u8; 16]>(2)?,
                r.get::<_, Option<[u8; 16]>>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?;
        rows.map(|row| {
            let (seq, kind, enrollment, request, revision) = row?;
            Ok(WorkItem {
                seq: from_sql(seq)?,
                kind: match kind.as_str() {
                    "disconnect" => WorkKind::Disconnect,
                    "cleanup" => WorkKind::Cleanup,
                    _ => return Err(corrupt()),
                },
                enrollment: EnrollmentId(enrollment),
                request: request.map(RequestId),
                revision: from_sql(revision)?,
            })
        })
        .collect()
    }

    /// Acknowledge finished work. Unknown sequence numbers are ignored (idempotent).
    pub fn complete_policy_work(&mut self, seq: u64) -> Result<(), PolicyError> {
        let seq = sql_count(seq)?;
        self.transaction(|tx| {
            tx.connection()
                .execute("DELETE FROM policy_work WHERE seq = ?1", [seq])?;
            Ok(())
        })
    }
}

/// Recheck a decision inside the caller's own transaction, immediately before an
/// effect (session issuance, provisioning callback, dispatch install). Fails once the
/// request, its grant or its enrollment has left service or the route expired.
pub fn check_authorization(
    tx: &Tx<'_>,
    authorization: &Authorization,
    now: u64,
) -> Result<(), PolicyError> {
    let current = current_authorization(tx.connection(), &authorization.request, now)?;
    if current.digest != authorization.digest {
        return Err(PolicyError::WrongSubject);
    }
    Ok(())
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

/// End what time has ended. Idempotent, and terminal states never come back, so a
/// clock that moves backwards cannot revive anything.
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
    conn.execute(
        "DELETE FROM route_requests WHERE status IN ('expired', 'revoked', 'released')
         AND expires_at < ?1",
        [now.saturating_sub(AUDIT_RETENTION as i64)],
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
                    r.get::<_, i64>(22)?,
                    r.get::<_, i64>(23)?,
                ))
            },
        )
        .optional()?;
    let Some((raw, revision, grant_expires)) = row else {
        let view = load_request(conn, request, now)?;
        return Err(match view.status {
            RequestStatus::Revoked => PolicyError::Revoked,
            RequestStatus::Expired => PolicyError::Expired,
            RequestStatus::Released => PolicyError::AlreadyDecided,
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

struct RawGrant {
    id: [u8; 16],
    enrollment: [u8; 16],
    revision: i64,
    status: String,
    protocol: String,
    hostname: Option<String>,
    port_low: Option<i64>,
    port_high: Option<i64>,
    consent: String,
    private_network: bool,
    persistent: bool,
    max_lifetime: i64,
    quota: i64,
    created_at: i64,
    expires_at: i64,
}

impl RawGrant {
    fn read(r: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            enrollment: r.get(1)?,
            revision: r.get(2)?,
            status: r.get(3)?,
            protocol: r.get(4)?,
            hostname: r.get(5)?,
            port_low: r.get(6)?,
            port_high: r.get(7)?,
            consent: r.get(8)?,
            private_network: r.get(9)?,
            persistent: r.get(10)?,
            max_lifetime: r.get(11)?,
            quota: r.get(12)?,
            created_at: r.get(13)?,
            expires_at: r.get(14)?,
        })
    }

    fn view(self) -> Result<GrantView, PolicyError> {
        let range = || -> Result<PortRange, PolicyError> {
            let low = self.port_low.and_then(|p| u16::try_from(p).ok());
            let high = self.port_high.and_then(|p| u16::try_from(p).ok());
            match (low, high) {
                (Some(l), Some(h)) => PortRange::new(l, h).map_err(|_| corrupt()),
                _ => Err(corrupt()),
            }
        };
        let scope = match Protocol::parse(&self.protocol).ok_or_else(corrupt)? {
            Protocol::Http => GrantScope::Http(
                Hostname::parse(self.hostname.as_deref().ok_or_else(corrupt)?)
                    .map_err(|_| corrupt())?,
            ),
            Protocol::Tcp => GrantScope::Tcp(range()?),
            Protocol::Udp => GrantScope::Udp(range()?),
        };
        let spec = GrantSpec {
            scope,
            consent: match self.consent.as_str() {
                "automatic" => Consent::Automatic,
                "confirm" => Consent::Confirm,
                _ => return Err(corrupt()),
            },
            private_network: self.private_network,
            persistent: self.persistent,
            max_lifetime: from_sql(self.max_lifetime)?,
            quota: u32::try_from(self.quota).map_err(|_| corrupt())?,
            expires_at: from_sql(self.expires_at)?,
        };
        let id = GrantId(self.id);
        let enrollment = EnrollmentId(self.enrollment);
        Ok(GrantView {
            id,
            enrollment,
            digest: grant_digest(&id, &enrollment, &spec),
            revision: from_sql(self.revision)?,
            status: match self.status.as_str() {
                "active" => GrantStatus::Active,
                "expired" => GrantStatus::Expired,
                "revoked" => GrantStatus::Revoked,
                _ => return Err(corrupt()),
            },
            spec,
            created_at: from_sql(self.created_at)?,
        })
    }
}

fn load_grant(conn: &Connection, id: &GrantId) -> Result<GrantView, PolicyError> {
    conn.query_row(
        &format!("SELECT {GRANT_COLUMNS} FROM grants WHERE id = ?1"),
        [id.as_bytes().as_slice()],
        RawGrant::read,
    )
    .optional()?
    .ok_or(PolicyError::NotFound)?
    .view()
}

fn active_grants(
    conn: &Connection,
    enrollment: Option<&EnrollmentId>,
) -> Result<Vec<GrantView>, PolicyError> {
    let mut statement = conn.prepare(&format!(
        "SELECT {GRANT_COLUMNS} FROM grants WHERE status = 'active'
         AND (?1 IS NULL OR enrollment = ?1)"
    ))?;
    let rows = statement.query_map([enrollment.map(|e| e.as_bytes().to_vec())], RawGrant::read)?;
    rows.map(|row| row?.view()).collect()
}

fn scope_columns(scope: &GrantScope) -> (&'static str, Option<&str>, Option<u16>, Option<u16>) {
    match scope {
        GrantScope::Http(name) => ("http", Some(name.as_str()), None, None),
        GrantScope::Tcp(r) => ("tcp", None, Some(r.low().get()), Some(r.high().get())),
        GrantScope::Udp(r) => ("udp", None, Some(r.low().get()), Some(r.high().get())),
    }
}

// ---- Route request rows ----

fn port_binding(protocol: Protocol, port: NonZeroU16) -> PublicBinding {
    match protocol {
        Protocol::Udp => PublicBinding::Udp(port),
        _ => PublicBinding::Tcp(port),
    }
}

fn binding_in_use(conn: &Connection, binding: &PublicBinding) -> Result<bool, PolicyError> {
    let used: i64 = match binding {
        PublicBinding::Http(name) => conn.query_row(
            &format!(
                "SELECT count(*) FROM route_requests WHERE hostname = ?1 AND status IN {OPEN}"
            ),
            [name.as_str()],
            |r| r.get(0),
        )?,
        PublicBinding::Tcp(port) | PublicBinding::Udp(port) => conn.query_row(
            &format!(
                "SELECT count(*) FROM route_requests WHERE protocol = ?1 AND public_port = ?2
                 AND status IN {OPEN}"
            ),
            params![binding.protocol().as_str(), port.get()],
            |r| r.get(0),
        )?,
    };
    Ok(used > 0)
}

/// Draw a free port only from the grant's authorized range: random start, then scan.
fn allocate(
    conn: &Connection,
    protocol: Protocol,
    range: &PortRange,
    reserved: &Reserved,
    ids: &mut dyn Entropy,
) -> Result<NonZeroU16, PolicyError> {
    let mut statement = conn.prepare(&format!(
        "SELECT public_port FROM route_requests WHERE protocol = ?1 AND status IN {OPEN}
         AND public_port BETWEEN ?2 AND ?3"
    ))?;
    let used = statement
        .query_map(
            params![protocol.as_str(), range.low().get(), range.high().get()],
            |r| r.get::<_, u16>(0),
        )?
        .collect::<Result<Vec<_>, _>>()?;
    let size = u32::from(range.high().get() - range.low().get()) + 1;
    let mut draw = [0; 4];
    ids.fill(&mut draw)
        .map_err(|_| PolicyError::EntropyUnavailable)?;
    let start = u32::from_be_bytes(draw) % size;
    for i in 0..size {
        let offset = (start + i) % size;
        let port = u16::try_from(u32::from(range.low().get()) + offset).map_err(|_| corrupt())?;
        let port = NonZeroU16::new(port).ok_or_else(corrupt)?;
        if !reserved.port(protocol, port) && !used.contains(&port.get()) {
            return Ok(port);
        }
    }
    Err(PolicyError::PoolExhausted)
}

fn insert_request(
    conn: &Connection,
    view: &RouteRequestView,
    intent: &ObjectDigest,
) -> Result<(), PolicyError> {
    let (hostname, public_port) = match &view.public {
        PublicBinding::Http(name) => (Some(name.as_str()), None),
        PublicBinding::Tcp(p) | PublicBinding::Udp(p) => (None, Some(p.get())),
    };
    let (server_name, trust_root) = match &view.destination {
        Destination::Https {
            server_name,
            trust_root,
            ..
        } => (Some(server_name.as_str()), Some(trust_root.0.to_vec())),
        _ => (None, None),
    };
    let address = view.destination.address();
    let ip = match address.ip() {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    let inserted = conn.execute(
        "INSERT INTO route_requests (id, digest, enrollment, grant_id, operation, intent,
             policy_revision, protocol, hostname, public_port, scheme, address, port,
             server_name, trust_root, private_network, persistent, lifetime, status,
             created_at, confirm_by, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
             ?17, ?18, ?19, ?20, ?21, ?22)",
        params![
            view.id.as_bytes().as_slice(),
            view.digest.as_bytes().as_slice(),
            view.enrollment.as_bytes().as_slice(),
            view.grant.as_bytes().as_slice(),
            view.operation.as_bytes().as_slice(),
            intent.as_bytes().as_slice(),
            sql_count(view.policy_revision)?,
            view.public.protocol().as_str(),
            hostname,
            public_port,
            view.destination.scheme(),
            ip,
            address.port(),
            server_name,
            trust_root,
            view.private_network,
            view.persistent,
            sql_time(view.lifetime)?,
            view.status.as_str(),
            sql_time(view.created_at)?,
            view.confirm_by.map(sql_time).transpose()?,
            sql_time(view.expires_at)?,
        ],
    );
    match inserted.map_err(StoreError::from) {
        Ok(_) => Ok(()),
        Err(StoreError::Constraint) => Err(PolicyError::IdCollision),
        Err(other) => Err(other.into()),
    }
}

struct RawRequest {
    id: [u8; 16],
    digest: [u8; 32],
    enrollment: [u8; 16],
    grant: [u8; 16],
    operation: [u8; 16],
    intent: [u8; 32],
    policy_revision: i64,
    protocol: String,
    hostname: Option<String>,
    public_port: Option<i64>,
    scheme: String,
    address: Vec<u8>,
    port: i64,
    server_name: Option<String>,
    trust_root: Option<[u8; 32]>,
    private_network: bool,
    persistent: bool,
    lifetime: i64,
    status: String,
    created_at: i64,
    confirm_by: Option<i64>,
    expires_at: i64,
}

impl RawRequest {
    fn read(r: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            digest: r.get(1)?,
            enrollment: r.get(2)?,
            grant: r.get(3)?,
            operation: r.get(4)?,
            intent: r.get(5)?,
            policy_revision: r.get(6)?,
            protocol: r.get(7)?,
            hostname: r.get(8)?,
            public_port: r.get(9)?,
            scheme: r.get(10)?,
            address: r.get(11)?,
            port: r.get(12)?,
            server_name: r.get(13)?,
            trust_root: r.get(14)?,
            private_network: r.get(15)?,
            persistent: r.get(16)?,
            lifetime: r.get(17)?,
            status: r.get(18)?,
            created_at: r.get(19)?,
            confirm_by: r.get(20)?,
            expires_at: r.get(21)?,
        })
    }

    /// Rebuild the view and verify the stored digest still matches its fields.
    fn view(self, now: u64) -> Result<RouteRequestView, PolicyError> {
        let port = |p: i64| {
            u16::try_from(p)
                .ok()
                .and_then(NonZeroU16::new)
                .ok_or_else(corrupt)
        };
        let public = match (
            Protocol::parse(&self.protocol),
            self.hostname,
            self.public_port,
        ) {
            (Some(Protocol::Http), Some(name), None) => {
                PublicBinding::Http(Hostname::parse(&name).map_err(|_| corrupt())?)
            }
            (Some(Protocol::Tcp), None, Some(p)) => PublicBinding::Tcp(port(p)?),
            (Some(Protocol::Udp), None, Some(p)) => PublicBinding::Udp(port(p)?),
            _ => return Err(corrupt()),
        };
        let ip = match self.address.len() {
            4 => IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(self.address.as_slice()).map_err(|_| corrupt())?,
            )),
            16 => IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(self.address.as_slice()).map_err(|_| corrupt())?,
            )),
            _ => return Err(corrupt()),
        };
        let address = SocketAddr::new(ip, port(self.port)?.get());
        let destination = match (self.scheme.as_str(), self.server_name, self.trust_root) {
            ("http", None, None) => Destination::Http(address),
            ("https", Some(name), Some(root)) => Destination::Https {
                address,
                server_name: ServerName::parse(&name).map_err(|_| corrupt())?,
                trust_root: TrustRoot(root),
            },
            ("tcp", None, None) => Destination::Tcp(address),
            ("udp", None, None) => Destination::Udp(address),
            _ => return Err(corrupt()),
        };
        let confirm_by = self.confirm_by.map(from_sql).transpose()?;
        let expires_at = from_sql(self.expires_at)?;
        let mut status = RequestStatus::parse(&self.status).ok_or_else(corrupt)?;
        // Time has ended it even if no write has swept it yet.
        if (status == RequestStatus::Awaiting && confirm_by.is_some_and(|at| now >= at))
            || (matches!(status, RequestStatus::Awaiting | RequestStatus::Approved)
                && now >= expires_at)
        {
            status = RequestStatus::Expired;
        }
        let view = RouteRequestView {
            id: RequestId(self.id),
            digest: ObjectDigest(self.digest),
            enrollment: EnrollmentId(self.enrollment),
            grant: GrantId(self.grant),
            operation: OperationId(self.operation),
            policy_revision: from_sql(self.policy_revision)?,
            public,
            destination,
            private_network: self.private_network,
            persistent: self.persistent,
            lifetime: from_sql(self.lifetime)?,
            status,
            created_at: from_sql(self.created_at)?,
            confirm_by,
            expires_at,
        };
        if view.compute_digest() != view.digest {
            return Err(corrupt());
        }
        Ok(view)
    }
}

fn load_request(
    conn: &Connection,
    id: &RequestId,
    now: u64,
) -> Result<RouteRequestView, PolicyError> {
    conn.query_row(
        &format!("SELECT {REQUEST_COLUMNS} FROM route_requests r WHERE r.id = ?1"),
        [id.as_bytes().as_slice()],
        RawRequest::read,
    )
    .optional()?
    .ok_or(PolicyError::NotFound)?
    .view(now)
}

// ---- Audit ----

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
    conn.execute(PRUNE_DEVICE_AUDIT, [MAX_DEVICE_AUDIT])?;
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
        "DELETE FROM policy_audit WHERE at < ?1",
        [sql_time(now.saturating_sub(AUDIT_RETENTION))?],
    )?;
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
