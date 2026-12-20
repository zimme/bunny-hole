use super::grants::RawGrant;
use super::requests::RawRequest;
use super::{
    GRANT_COLUMNS, PolicyAuditRecord, REQUEST_COLUMNS, WorkItem, WorkKind, begin, corrupt,
    current_authorization, from_sql, load_enrollment, sql_count, sql_time,
};
use crate::identity::EnrollmentId;
use crate::owner::{ObjectDigest, ReadSession, VerifiedOwner};
use crate::policy::{
    Authorization, GrantStatus, GrantView, MAX_GRANTS, PolicyError, RequestId, RouteRequestView,
};
use crate::store::Store;
use rusqlite::params;

impl Store {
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
