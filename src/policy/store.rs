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
    RouteSpec, ServerName, TrustRoot, TrustedHttpSpec, grant_digest, trusted_http_approval_digest,
};
use crate::Consent;
use crate::identity::{EnrollmentId, Entropy, PublicKey, verification_phrase};
use crate::owner::{
    CommandSigner, ObjectDigest, OwnerAction, OwnerError, ReadSession, VerifiedOwner,
    VerifiedOwnerCommand,
};
use crate::store::{EnrollmentStatus, EnrollmentView, Store, StoreError, Tx};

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
            device: self.device,
            phrase: verification_phrase(host, &self.device),
            status: EnrollmentStatus::Active,
            created_at: self.created_at,
            revision: self.revision,
        })
    }
}

// Called only after checking the signed command and validating the scope
// in the surrounding enrollment or standalone grant operation.
fn insert_grant(
    conn: &Connection,
    command: &VerifiedOwnerCommand,
    enrollment: &EnrollmentId,
    spec: &GrantSpec,
    now: u64,
    ids: &mut dyn Entropy,
) -> Result<GrantView, PolicyError> {
    let active = active_grants(conn, None)?;
    if active
        .iter()
        .any(|g| grants_conflict(g, enrollment, &spec.scope))
    {
        return Err(PolicyError::Overlap);
    }
    if let GrantScope::Http(name) = &spec.scope
        && trusted_http_name_in_use(conn, enrollment, name)?
    {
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
    let revision = load_enrollment(conn, enrollment)?.revision + 1;
    advance(conn, enrollment)?;
    let (protocol, hostname, low, high) = scope_columns(&spec.scope);
    let inserted = conn.execute(
        "INSERT INTO grants (id, enrollment, revision, status, protocol, hostname,
                     port_low, port_high, consent, private_network, persistent, max_lifetime,
                     quota, created_at, expires_at, dynamic_http)
                 VALUES (?1, ?2, ?3, 'active', ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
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
            sql_time(now)?,
            sql_time(spec.expires_at)?,
            matches!(spec.scope, GrantScope::HttpDynamic(_)),
        ],
    );
    match inserted.map_err(StoreError::from) {
        Ok(_) => {}
        Err(StoreError::Constraint) => {
            return Err(grant_refusal(conn, enrollment, &spec.scope)?);
        }
        Err(other) => return Err(other.into()),
    }
    let view = load_grant(conn, &id)?;
    owner_audit(
        conn,
        now,
        "grant-created",
        command,
        enrollment,
        Some(&view.digest),
        revision,
    )?;
    Ok(view)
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
        self.apply_enrollment_grants(
            command,
            id,
            &[],
            None,
            false,
            now,
            &mut crate::identity::OsEntropy,
        )
    }

    /// One proof covers the complete ordered list. No permission is published
    /// if any scope conflicts or fails to persist.
    pub fn approve_device_with_grants(
        &mut self,
        command: VerifiedOwnerCommand,
        id: &EnrollmentId,
        grants: &[GrantSpec],
        reserved: &Reserved,
        now: u64,
        ids: &mut dyn Entropy,
    ) -> Result<u64, PolicyError> {
        Self::validate_enrollment_grants(grants, reserved, now)?;
        self.apply_enrollment_grants(command, id, grants, None, false, now, ids)
    }

    /// One proof adds exact grants to an active enrollment in a single transaction.
    pub fn extend_device_access(
        &mut self,
        command: VerifiedOwnerCommand,
        id: &EnrollmentId,
        grants: &[GrantSpec],
        reserved: &Reserved,
        now: u64,
        ids: &mut dyn Entropy,
    ) -> Result<u64, PolicyError> {
        if grants.is_empty() {
            return Err(PolicyError::GrantLimit);
        }
        Self::validate_enrollment_grants(grants, reserved, now)?;
        self.apply_enrollment_grants(command, id, grants, None, true, now, ids)
    }

    /// Approve or extend a device with an explicit passkey-bound trusted HTTP grant.
    #[allow(clippy::too_many_arguments)]
    pub fn approve_trusted_http(
        &mut self,
        command: VerifiedOwnerCommand,
        id: &EnrollmentId,
        grants: &[GrantSpec],
        trusted_http: &TrustedHttpSpec,
        extend_access: bool,
        reserved: &Reserved,
        now: u64,
        ids: &mut dyn Entropy,
    ) -> Result<u64, PolicyError> {
        Self::validate_enrollment_grants(grants, reserved, now)?;
        trusted_http.validate(reserved, now)?;
        self.apply_enrollment_grants(
            command,
            id,
            grants,
            Some(trusted_http),
            extend_access,
            now,
            ids,
        )
    }

    fn validate_enrollment_grants(
        grants: &[GrantSpec],
        reserved: &Reserved,
        now: u64,
    ) -> Result<(), PolicyError> {
        if grants.len() > super::MAX_INITIAL_GRANTS {
            return Err(PolicyError::GrantLimit);
        }
        for spec in grants {
            spec.validate(reserved, now)?;
            if spec.private_network {
                return Err(PolicyError::PrivateNetworkNotGranted);
            }
            if let GrantScope::Tcp(range) | GrantScope::Udp(range) = &spec.scope
                && range.low() != range.high()
            {
                return Err(PolicyError::InvalidPorts);
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_enrollment_grants(
        &mut self,
        command: VerifiedOwnerCommand,
        id: &EnrollmentId,
        grants: &[GrantSpec],
        trusted_http: Option<&TrustedHttpSpec>,
        extend_access: bool,
        now: u64,
        ids: &mut dyn Entropy,
    ) -> Result<u64, PolicyError> {
        let now_sql = sql_time(now)?;
        let host = *self.host_key();
        self.transaction(|tx| {
            let conn = tx.connection();
            begin(conn, now_sql)?;
            let e = load_enrollment(conn, id)?;
            let identity = e.digest(&host);
            let mut subject = if extend_access {
                super::access_extension_digest(identity, id, grants)
            } else {
                super::approval_digest(identity, id, grants)
            };
            if let Some(terms) = trusted_http {
                if !matches!(command.signer(), CommandSigner::Passkey(_)) {
                    return Err(PolicyError::WrongAction);
                }
                subject = trusted_http_approval_digest(subject, id, terms, extend_access);
            }
            authorize(
                tx,
                &command,
                OwnerAction::ApproveEnrollment,
                &subject,
                e.revision,
            )?;
            let mut current = e.revision;
            if extend_access {
                match e.status.as_str() {
                    "active" => {}
                    "revoked" => return Err(PolicyError::Revoked),
                    _ => return Err(PolicyError::NotActive),
                }
            } else {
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
                current += 1;
                owner_audit(
                    conn,
                    now,
                    "enrollment-approved",
                    &command,
                    id,
                    None,
                    current,
                )?;
            }
            for spec in grants {
                current = insert_grant(conn, &command, id, spec, now, ids)?.revision;
            }
            if let Some(terms) = trusted_http {
                current = insert_grant(conn, &command, id, &terms.grant(), now, ids)?.revision;
            }
            Ok(current)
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
            begin(conn, now_sql)?;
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
            begin(conn, now_sql)?;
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
            insert_grant(conn, &command, enrollment, spec, now, ids)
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
            begin(conn, now_sql)?;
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
            begin(conn, now_sql)?;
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
                RequestStatus::Approved | RequestStatus::Released | RequestStatus::Denied => {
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

    /// Owner denial of one awaiting route request. A denial advances the
    /// enrollment revision but creates no route authorization or cleanup work.
    pub fn deny_route(
        &mut self,
        command: VerifiedOwnerCommand,
        request: &RequestId,
        now: u64,
    ) -> Result<RouteRequestView, PolicyError> {
        let now_sql = sql_time(now)?;
        self.transaction(|tx| {
            let conn = tx.connection();
            begin(conn, now_sql)?;
            let view = load_request(conn, request, now)?;
            let e = load_enrollment(conn, &view.enrollment)?;
            authorize(
                tx,
                &command,
                OwnerAction::DenyRequest,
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
                RequestStatus::Approved | RequestStatus::Denied | RequestStatus::Released => {
                    return Err(PolicyError::AlreadyDecided);
                }
                RequestStatus::Expired => return Err(PolicyError::Expired),
                RequestStatus::Revoked => return Err(PolicyError::Revoked),
            }
            conn.execute(
                "UPDATE route_requests SET status = 'released', denied = 1
                 WHERE id = ?1 AND status = 'awaiting' AND denied = 0",
                [request.as_bytes().as_slice()],
            )?;
            let revision = e.revision + 1;
            advance(conn, &view.enrollment)?;
            owner_audit(
                conn,
                now,
                "route-denied",
                &command,
                &view.enrollment,
                Some(&view.digest),
                revision,
            )?;
            load_request(conn, request, now)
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
            begin(conn, now_sql)?;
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
            let grants = active_grants(conn, Some(enrollment))?;
            let candidates: Vec<&GrantView> = grants
                .iter()
                .filter(|g| !matches!(g.spec.scope, GrantScope::HttpDynamic(_)))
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
                [] => trusted_http_grant(conn, enrollment, &grants, reserved, &spec.public)?,
                [only] => only,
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
            let backlog: i64 = conn.query_row(
                "SELECT count(*) FROM policy_work WHERE enrollment = ?1 AND kind = 'cleanup'",
                [enrollment.as_bytes().as_slice()],
                |r| r.get(0),
            )?;
            if backlog >= MAX_PENDING_CLEANUP {
                return Err(PolicyError::QuotaExceeded);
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
                (PublicRequest::Http(_), GrantScope::Http(name))
                | (PublicRequest::Http(Some(name)), GrantScope::HttpDynamic(_)) => {
                    reserved.check_name(name)?;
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
            conn.execute(
                PRUNE_ENDED_REQUESTS,
                params![enrollment.as_bytes().as_slice(), MAX_RETAINED_REQUESTS],
            )?;
            insert_request(conn, &view, &intent)?;
            let event = match status {
                RequestStatus::Approved => "route-approved",
                _ => "route-requested",
            };
            device_audit(conn, now, event, enrollment, Some(&view.digest), e.revision)?;
            Ok(view)
        })
    }

    /// Read-only preflight for staging an atomic persistent HTTP route replacement.
    /// Does not modify policy state; commit revalidates everything in one transaction.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn validate_http_replacement(
        &self,
        device: &PublicKey,
        session: &crate::session::SessionHandle,
        predecessor: &RequestId,
        operation: &OperationId,
        spec: RouteSpec,
        reserved: &Reserved,
        now: u64,
    ) -> Result<Hostname, PolicyError> {
        let conn = self.reader();
        let high: Option<i64> = conn
            .query_row(
                "SELECT high_water FROM policy_clock WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let effective_now = match high {
            Some(value) => from_sql(value)?.max(now),
            None => now,
        };
        let (host, _, _, _, _) = check_http_replacement(
            conn,
            device,
            session,
            predecessor,
            operation,
            spec,
            reserved,
            effective_now,
        )?;
        Ok(host)
    }

    /// Atomically replace an active persistent HTTP route keeping the exact same
    /// public hostname under the same enrollment and automatic exact-HTTP grant.
    /// Any policy, identity, or reservation failure rolls back completely and leaves
    /// the predecessor active.
    #[allow(clippy::too_many_arguments)]
    pub fn replace_http_route(
        &mut self,
        device: &PublicKey,
        session: &crate::session::SessionHandle,
        predecessor: &RequestId,
        operation: &OperationId,
        spec: RouteSpec,
        reserved: &Reserved,
        now: u64,
        ids: &mut dyn Entropy,
    ) -> Result<(Authorization, crate::routes::Reservation), PolicyError> {
        self.replace_http_route_with_id(
            device,
            session,
            predecessor,
            operation,
            spec,
            reserved,
            now,
            ids,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn replace_http_route_with_id(
        &mut self,
        device: &PublicKey,
        session: &crate::session::SessionHandle,
        predecessor: &RequestId,
        operation: &OperationId,
        spec: RouteSpec,
        reserved: &Reserved,
        now: u64,
        ids: &mut dyn Entropy,
        assigned_id: Option<RequestId>,
    ) -> Result<(Authorization, crate::routes::Reservation), PolicyError> {
        let now_sql = sql_time(now)?;
        let session_generation = session.generation().get();
        if session_generation == 0 || !session.is_current() || session.device() != device {
            return Err(PolicyError::NotActive);
        }
        let generation = sql_count(session_generation)?;
        self.transaction(|tx| {
            let conn = tx.connection();
            begin(conn, now_sql)?;
            let high: i64 = conn.query_row(
                "SELECT high_water FROM policy_clock WHERE singleton = 1",
                [],
                |row| row.get(0),
            )?;
            let effective_now = from_sql(high)?.max(now);
            let (host, spec, intent, e, grant) = check_http_replacement(
                conn,
                device,
                session,
                predecessor,
                operation,
                spec,
                reserved,
                effective_now,
            )?;
            let expires_at = effective_now
                .checked_add(spec.lifetime)
                .ok_or(PolicyError::InvalidTime)?
                .min(grant.spec.expires_at);
            if expires_at <= effective_now {
                return Err(PolicyError::Expired);
            }
            let id = match assigned_id {
                Some(id) => id,
                None => RequestId::random(ids).map_err(|_| PolicyError::EntropyUnavailable)?,
            };
            if id == *predecessor {
                return Err(PolicyError::IdCollision);
            }
            let mut view = RouteRequestView {
                id,
                digest: ObjectDigest([0; 32]),
                enrollment: e.id,
                grant: grant.id,
                operation: *operation,
                policy_revision: e.revision,
                public: PublicBinding::Http(host),
                destination: spec.destination,
                private_network: spec.private_network,
                persistent: true,
                lifetime: spec.lifetime,
                status: RequestStatus::Approved,
                created_at: effective_now,
                confirm_by: None,
                expires_at,
            };
            view.digest = view.compute_digest();
            let released = conn.execute(
                "UPDATE route_requests SET status = 'released'
                 WHERE id = ?1 AND enrollment = ?2 AND status = 'approved'",
                params![
                    predecessor.as_bytes().as_slice(),
                    e.id.as_bytes().as_slice()
                ],
            )?;
            if released != 1 {
                return Err(PolicyError::NotActive);
            }
            conn.execute(
                PRUNE_ENDED_REQUESTS,
                params![e.id.as_bytes().as_slice(), MAX_RETAINED_REQUESTS],
            )?;
            insert_request(conn, &view, &intent)?;
            let transferred = conn.execute(
                "UPDATE route_reservations
                 SET request = ?1, session_generation = ?2, local_bound = 1,
                     ingress_verified = 1, lease_expires_at = NULL
                 WHERE request = ?3 AND protocol = 'http' AND persistent = 1
                   AND state = 'ready' AND session_generation = ?2
                   AND quarantine_until IS NULL",
                params![
                    id.as_bytes().as_slice(),
                    generation,
                    predecessor.as_bytes().as_slice()
                ],
            )?;
            if transferred != 1 {
                return Err(PolicyError::NotActive);
            }
            conn.execute(
                "DELETE FROM policy_work WHERE kind = 'cleanup' AND request = ?1",
                [predecessor.as_bytes().as_slice()],
            )?;
            device_audit(
                conn,
                effective_now,
                "route-replaced",
                &e.id,
                Some(&view.digest),
                e.revision,
            )?;
            let auth = current_authorization(conn, &id, effective_now)?;
            let reservation = crate::routes::load_reservation(conn, &id)?;
            Ok((auth, reservation))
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
            begin(conn, now_sql)?;
            let e = device_enrollment(conn, device, enrollment)?;
            let view = load_request(conn, request, now)?;
            if view.enrollment != *enrollment {
                return Err(PolicyError::NotFound);
            }
            match view.status {
                RequestStatus::Awaiting | RequestStatus::Approved => {}
                RequestStatus::Released | RequestStatus::Denied => {
                    return Err(PolicyError::AlreadyDecided);
                }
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

    // ---- Time ----

    /// Periodic sweep for A06 (call at least every few seconds while running and at
    /// startup): ends what time has ended, queues cleanup for expired approved routes
    /// and purges past retention. Subject to the same clock rule as every write.
    pub fn sweep_policy(&mut self, now: u64) -> Result<(), PolicyError> {
        let now_sql = sql_time(now)?;
        self.transaction(|tx| begin(tx.connection(), now_sql))
    }

    /// Owner confirmation that the trusted clock really moved ahead (for example after
    /// a long outage): raises the high-water mark without sweeping or purging.
    pub fn advance_policy_clock(
        &mut self,
        _owner: &VerifiedOwner,
        now: u64,
    ) -> Result<(), PolicyError> {
        let now_sql = sql_time(now)?;
        self.transaction(|tx| {
            let conn = tx.connection();
            conn.execute(
                "INSERT INTO policy_clock (singleton, high_water) VALUES (1, ?1)
                 ON CONFLICT (singleton) DO UPDATE SET high_water = max(high_water, ?1)",
                [now_sql],
            )?;
            Ok(())
        })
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

    /// A browser session may list the current grants only. Do not materialize
    /// the device's unbounded history of expired or revoked grants.
    pub(crate) fn dashboard_grants(
        &self,
        session: &crate::owner::ReadSession,
        enrollment: &EnrollmentId,
        now: u64,
    ) -> Result<Vec<GrantView>, PolicyError> {
        if now >= session.expires_at() {
            return Err(PolicyError::NotFound);
        }
        let conn = self.reader();
        load_enrollment(conn, enrollment)?;
        let mut statement = conn.prepare(&format!(
            "SELECT {GRANT_COLUMNS} FROM grants WHERE enrollment = ?1 AND status = 'active'
             AND expires_at > ?2 ORDER BY created_at, id LIMIT ?3"
        ))?;
        let rows = statement.query_map(
            params![enrollment.as_bytes().as_slice(), sql_time(now)?, MAX_GRANTS],
            RawGrant::read,
        )?;
        rows.map(|row| row?.view()).collect()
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
        self.read_route_requests(enrollment, now)
    }

    pub fn dashboard_route_requests(
        &self,
        _session: &ReadSession,
        enrollment: &EnrollmentId,
        now: u64,
    ) -> Result<Vec<RouteRequestView>, PolicyError> {
        self.read_route_requests(enrollment, now)
    }

    fn read_route_requests(
        &self,
        enrollment: &EnrollmentId,
        now: u64,
    ) -> Result<Vec<RouteRequestView>, PolicyError> {
        let conn = self.reader();
        load_enrollment(conn, enrollment)?;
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
            tx.connection().execute(
                "DELETE FROM policy_work WHERE seq = ?1
                     AND (kind <> 'cleanup' OR request NOT IN
                         (SELECT request FROM route_reservations))",
                [seq],
            )?;
            Ok(())
        })
    }
}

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
    dynamic_http: bool,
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
            dynamic_http: r.get(15)?,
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
            Protocol::Http => {
                let name = Hostname::parse(self.hostname.as_deref().ok_or_else(corrupt)?)
                    .map_err(|_| corrupt())?;
                if self.dynamic_http {
                    GrantScope::HttpDynamic(name)
                } else {
                    GrantScope::Http(name)
                }
            }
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
        GrantScope::Http(name) | GrantScope::HttpDynamic(name) => {
            ("http", Some(name.as_str()), None, None)
        }
        GrantScope::Tcp(r) => ("tcp", None, Some(r.low().get()), Some(r.high().get())),
        GrantScope::Udp(r) => ("udp", None, Some(r.low().get()), Some(r.high().get())),
    }
}

fn grants_conflict(grant: &GrantView, enrollment: &EnrollmentId, scope: &GrantScope) -> bool {
    match (&grant.spec.scope, scope) {
        (GrantScope::HttpDynamic(_), GrantScope::HttpDynamic(_)) => &grant.enrollment == enrollment,
        (existing, proposed) => existing.overlaps(proposed),
    }
}

fn trusted_http_grant<'a>(
    conn: &Connection,
    enrollment: &EnrollmentId,
    grants: &'a [GrantView],
    reserved: &Reserved,
    public: &PublicRequest,
) -> Result<&'a GrantView, PolicyError> {
    let PublicRequest::Http(Some(name)) = public else {
        return Err(PolicyError::NoGrant);
    };
    let (grant, zone) = grants
        .iter()
        .find_map(|grant| match &grant.spec.scope {
            GrantScope::HttpDynamic(zone) => Some((grant, zone)),
            _ => None,
        })
        .ok_or(PolicyError::NoGrant)?;

    reserved.check_trusted_http_name(zone, name)?;
    let foreign_grant: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM grants WHERE protocol = 'http' AND dynamic_http = 0
                       AND hostname = ?1 AND status = 'active' AND enrollment <> ?2)",
        params![name.as_str(), enrollment.as_bytes().as_slice()],
        |r| r.get(0),
    )?;
    if foreign_grant {
        return Err(PolicyError::NoGrant);
    }
    Ok(grant)
}

// An exact grant cannot take a name from another device's open trusted HTTP request
// or reservation. The write transaction serializes this check with route requests.
fn trusted_http_name_in_use(
    conn: &Connection,
    enrollment: &EnrollmentId,
    name: &Hostname,
) -> Result<bool, PolicyError> {
    Ok(conn.query_row(
        &format!(
            "SELECT EXISTS (SELECT 1 FROM route_requests r JOIN grants g ON g.id = r.grant_id
             WHERE r.hostname = ?1 AND r.enrollment <> ?2 AND g.dynamic_http = 1
             AND (r.status IN {OPEN}
                  OR EXISTS (SELECT 1 FROM route_reservations res WHERE res.request = r.id)))"
        ),
        params![name.as_str(), enrollment.as_bytes().as_slice()],
        |r| r.get(0),
    )?)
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
                "SELECT (SELECT count(*) FROM route_requests WHERE hostname = ?1 AND status IN {OPEN})
                      + (SELECT count(*) FROM route_reservations WHERE hostname = ?1)"
            ),
            [name.as_str()],
            |r| r.get(0),
        )?,
        PublicBinding::Tcp(port) | PublicBinding::Udp(port) => conn.query_row(
            &format!(
                "SELECT (SELECT count(*) FROM route_requests WHERE protocol = ?1 AND public_port = ?2
                          AND status IN {OPEN})
                      + (SELECT count(*) FROM route_reservations WHERE protocol = ?1 AND public_port = ?2)"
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
         AND public_port BETWEEN ?2 AND ?3
         UNION SELECT public_port FROM route_reservations WHERE protocol = ?1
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
        Err(StoreError::Constraint) if binding_in_use(conn, &view.public)? => {
            Err(PolicyError::BindingInUse)
        }
        Err(StoreError::Constraint) => Err(PolicyError::IdCollision),
        Err(other) => Err(other.into()),
    }
}

/// Name the schema rule that refused a grant insert.
fn grant_refusal(
    conn: &Connection,
    enrollment: &EnrollmentId,
    scope: &GrantScope,
) -> Result<PolicyError, PolicyError> {
    let e = load_enrollment(conn, enrollment)?;
    if e.status != "active" {
        return Ok(PolicyError::NotActive);
    }
    let active = active_grants(conn, None)?;
    if active.iter().any(|g| grants_conflict(g, enrollment, scope)) {
        return Ok(PolicyError::Overlap);
    }
    if active
        .iter()
        .filter(|g| g.enrollment == *enrollment)
        .count()
        >= MAX_GRANTS as usize
    {
        return Ok(PolicyError::GrantLimit);
    }
    Ok(PolicyError::IdCollision)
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
    denied: bool,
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
            denied: r.get(22)?,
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
        let mut status = if self.denied {
            RequestStatus::Denied
        } else {
            RequestStatus::parse(&self.status).ok_or_else(corrupt)?
        };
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

#[allow(clippy::too_many_arguments)]
fn check_http_replacement(
    conn: &Connection,
    device: &PublicKey,
    session: &crate::session::SessionHandle,
    predecessor: &RequestId,
    operation: &OperationId,
    spec: RouteSpec,
    reserved: &Reserved,
    now: u64,
) -> Result<(Hostname, RouteSpec, ObjectDigest, Enrollment, GrantView), PolicyError> {
    let session_generation = session.generation().get();
    if session_generation == 0 || !session.is_current() || session.device() != device {
        return Err(PolicyError::NotActive);
    }
    let spec = spec.validate()?;
    if !spec.persistent {
        return Err(PolicyError::PersistentNotGranted);
    }
    let host = match (&spec.public, &spec.destination) {
        (PublicRequest::Http(Some(host)), Destination::Http(_)) => host.clone(),
        _ => return Err(PolicyError::ProtocolMismatch),
    };
    reserved.check_name(&host)?;
    let intent = spec.intent();
    let enrollment = session.enrollment();
    let e = device_enrollment(conn, device, enrollment)?;
    match e.status.as_str() {
        "active" => {}
        "revoked" => return Err(PolicyError::Revoked),
        _ => return Err(PolicyError::NotActive),
    }
    let existing = conn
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
    if let Some(raw) = existing {
        if raw.intent != *intent.as_bytes() {
            return Err(PolicyError::Conflict);
        }
        return Err(PolicyError::AlreadyDecided);
    }
    let prev = current_authorization(conn, predecessor, now)?;
    if prev.enrollment() != enrollment {
        return Err(PolicyError::NotFound);
    }
    if !prev.persistent() {
        return Err(PolicyError::NotActive);
    }
    if prev.public() != &PublicBinding::Http(host.clone()) {
        return Err(PolicyError::ProtocolMismatch);
    }
    let reservation = crate::routes::load_reservation(conn, predecessor)?;
    if reservation.state != crate::routes::ReservationState::Ready
        || !reservation.persistent
        || reservation.quarantine_until.is_some()
        || reservation.session_generation != Some(session_generation)
        || reservation.public != PublicBinding::Http(host.clone())
    {
        return Err(PolicyError::NotActive);
    }
    let grant = load_grant(conn, prev.grant())?;
    if grant.enrollment != *enrollment {
        return Err(PolicyError::NoGrant);
    }
    match grant.status {
        GrantStatus::Active if now < grant.spec.expires_at => {}
        GrantStatus::Revoked => return Err(PolicyError::Revoked),
        _ => return Err(PolicyError::Expired),
    }
    if grant.spec.scope != GrantScope::Http(host.clone()) {
        return Err(PolicyError::NoGrant);
    }
    if grant.spec.consent != Consent::Automatic {
        return Err(PolicyError::NotActive);
    }
    if !grant.spec.persistent {
        return Err(PolicyError::PersistentNotGranted);
    }
    if spec.private_network && !grant.spec.private_network {
        return Err(PolicyError::PrivateNetworkNotGranted);
    }
    if spec.lifetime > grant.spec.max_lifetime {
        return Err(PolicyError::InvalidLifetime);
    }
    let backlog: i64 = conn.query_row(
        "SELECT count(*) FROM policy_work WHERE enrollment = ?1 AND kind = 'cleanup'",
        [enrollment.as_bytes().as_slice()],
        |r| r.get(0),
    )?;
    if backlog >= MAX_PENDING_CLEANUP {
        return Err(PolicyError::QuotaExceeded);
    }
    Ok((host, spec, intent, e, grant))
}

fn corrupt() -> PolicyError {
    PolicyError::Store(StoreError::Database)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::EntropyUnavailable;
    use crate::store::open_host_state;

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
        let dir = std::env::temp_dir().join(format!("bunny-hole-a04-unit-{}", std::process::id()));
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
                    params![enrollment.as_bytes().as_slice(), [3u8; 32].as_slice()],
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
            std::env::temp_dir().join(format!("bunny-hole-a04-refusal-{}", std::process::id()));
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
                    params![enrollment.as_bytes().as_slice(), [3u8; 32].as_slice()],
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
