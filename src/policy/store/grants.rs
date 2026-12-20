use super::requests::grant_refusal;
use super::{
    GRANT_COLUMNS, OPEN, advance, authorize, begin, corrupt, from_sql, load_enrollment,
    owner_audit, sql_count, sql_time,
};
use crate::Consent;
use crate::identity::{EnrollmentId, Entropy};
use crate::owner::{CommandSigner, OwnerAction, VerifiedOwnerCommand};
use crate::policy::{
    GrantId, GrantScope, GrantSpec, GrantStatus, GrantView, Hostname, MAX_GRANTS,
    MAX_INITIAL_GRANTS, PolicyError, PortRange, Protocol, PublicRequest, Reserved, TrustedHttpSpec,
    access_extension_digest, approval_digest, consent_str, grant_digest,
    trusted_http_approval_digest,
};
use crate::store::{Store, StoreError};
use rusqlite::{Connection, OptionalExtension, params};

pub(super) fn insert_grant(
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
            consent_str(spec.consent),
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
        if grants.len() > MAX_INITIAL_GRANTS {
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
        let host = self.host_key().clone();
        self.transaction(|tx| {
            let conn = tx.connection();
            begin(conn, now_sql)?;
            let e = load_enrollment(conn, id)?;
            let identity = e.digest(&host);
            let mut subject = if extend_access {
                access_extension_digest(identity, id, grants)
            } else {
                approval_digest(identity, id, grants)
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
        let host = self.host_key().clone();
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
}

pub(super) struct RawGrant {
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
    pub(super) fn read(r: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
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

    pub(super) fn view(self) -> Result<GrantView, PolicyError> {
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

pub(super) fn load_grant(conn: &Connection, id: &GrantId) -> Result<GrantView, PolicyError> {
    conn.query_row(
        &format!("SELECT {GRANT_COLUMNS} FROM grants WHERE id = ?1"),
        [id.as_bytes().as_slice()],
        RawGrant::read,
    )
    .optional()?
    .ok_or(PolicyError::NotFound)?
    .view()
}

pub(super) fn active_grants(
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

pub(super) fn scope_columns(
    scope: &GrantScope,
) -> (&'static str, Option<&str>, Option<u16>, Option<u16>) {
    match scope {
        GrantScope::Http(name) | GrantScope::HttpDynamic(name) => {
            ("http", Some(name.as_str()), None, None)
        }
        GrantScope::Tcp(r) => ("tcp", None, Some(r.low().get()), Some(r.high().get())),
        GrantScope::Udp(r) => ("udp", None, Some(r.low().get()), Some(r.high().get())),
    }
}

pub(super) fn grants_conflict(
    grant: &GrantView,
    enrollment: &EnrollmentId,
    scope: &GrantScope,
) -> bool {
    match (&grant.spec.scope, scope) {
        (GrantScope::HttpDynamic(_), GrantScope::HttpDynamic(_)) => &grant.enrollment == enrollment,
        (existing, proposed) => existing.overlaps(proposed),
    }
}

pub(super) fn trusted_http_grant<'a>(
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
pub(super) fn trusted_http_name_in_use(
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
