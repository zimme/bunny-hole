use super::grants::{active_grants, grants_conflict, load_grant, trusted_http_grant};
use super::{
    Enrollment, MAX_PENDING_CLEANUP, MAX_RETAINED_REQUESTS, OPEN, PRUNE_ENDED_REQUESTS,
    REQUEST_COLUMNS, advance, authorize, begin, corrupt, current_authorization, device_audit,
    device_enrollment, from_sql, load_enrollment, owner_audit, sql_count, sql_time,
};
use crate::Consent;
use crate::identity::{EnrollmentId, Entropy, PublicKey};
use crate::owner::{ObjectDigest, OwnerAction, VerifiedOwnerCommand};
use crate::policy::{
    Authorization, CONFIRMATION_WINDOW, Destination, GrantId, GrantScope, GrantStatus, GrantView,
    Hostname, MAX_GRANTS, OperationId, PolicyError, PortRange, Protocol, PublicBinding,
    PublicRequest, RequestId, RequestStatus, Reserved, RouteRequestView, RouteSpec, ServerName,
    TrustRoot,
};
use crate::store::{Store, StoreError};
use rusqlite::{Connection, OptionalExtension, params};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU16;

impl Store {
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
}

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

pub(super) fn insert_request(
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
pub(super) fn grant_refusal(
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

pub(super) struct RawRequest {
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
    pub(super) fn read(r: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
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
    pub(super) fn view(self, now: u64) -> Result<RouteRequestView, PolicyError> {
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

pub(super) fn load_request(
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
