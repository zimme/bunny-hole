//! Credential-separated route publication worker (O06).
//!
//! The host can submit only a signed, versioned intent for an exact hostname. The
//! worker owns the provider adapter and the durable ownership ledger. Provider
//! credentials belong in the adapter's private runtime configuration and are never
//! passed through an intent, result, error or ledger row.

pub mod bunny;
pub mod native;
mod snapshot;
pub(crate) use snapshot::{authenticate_poll, signed_snapshot};
pub use snapshot::{snapshot_request, verify_snapshot};

use crate::identity::{HostIdentity, PublicKey, SIGNATURE_LEN, Signature};
use rusqlite::{Connection, OptionalExtension, params};
use std::sync::Mutex;

const INTENT_TAG: &[u8] = b"bunny-hole/provision-intent/v2";
const MAX_ID_LEN: usize = 256;
const MAX_RETRY_SECONDS: u64 = 300;
const CLAIM_LEASE_SECONDS: u64 = 60;

/// Typed state-machine states for provisioning intents stored in the ledger.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntentState {
    Pending,
    Ready,
    Released,
    Blocked,
    Quarantined,
}

impl IntentState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Ready => "ready",
            Self::Released => "released",
            Self::Blocked => "blocked",
            Self::Quarantined => "quarantined",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "ready" => Some(Self::Ready),
            "released" => Some(Self::Released),
            "blocked" => Some(Self::Blocked),
            "quarantined" => Some(Self::Quarantined),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Operation {
    Ensure,
    Release,
}

impl Operation {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ensure => "ensure",
            Self::Release => "release",
        }
    }
    fn parse(value: &str) -> Option<Self> {
        match value {
            "ensure" => Some(Self::Ensure),
            "release" => Some(Self::Release),
            _ => None,
        }
    }
}

/// A bounded request. `id` is also the idempotency key; operation contents cannot be
/// changed after first delivery. Zone, Pull Zone, record IDs, provider URLs and
/// credentials are deliberately not host-selectable.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub id: [u8; 32],
    /// Stable host-generated identity for one authorized route across ensure/release
    /// operations. Unlike `id`, this survives multiple idempotent intents.
    pub route_id: [u8; 32],
    pub operation: Operation,
    pub hostname: String,
    pub grant_id: [u8; 16],
    pub grant_revision: u64,
    pub route_revision: u64,
    pub session_generation: u64,
}

impl Intent {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.hostname.len());
        out.extend_from_slice(INTENT_TAG);
        out.extend_from_slice(&self.id);
        out.extend_from_slice(&self.route_id);
        out.push(match self.operation {
            Operation::Ensure => 1,
            Operation::Release => 2,
        });
        put_bytes(&mut out, self.hostname.as_bytes());
        out.extend_from_slice(&self.grant_id);
        out.extend_from_slice(&self.grant_revision.to_be_bytes());
        out.extend_from_slice(&self.route_revision.to_be_bytes());
        out.extend_from_slice(&self.session_generation.to_be_bytes());
        out
    }

    pub fn sign(&self, key: &HostIdentity) -> SignedIntent {
        SignedIntent {
            intent: self.clone(),
            signature: key.sign(&self.signing_bytes()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedIntent {
    pub intent: Intent,
    pub signature: Signature,
}

impl SignedIntent {
    /// Hybrid Ed25519 + ML-DSA-65 verification. Call this at the authenticated queue/API boundary.
    pub fn verify(&self, host_key: &PublicKey) -> Result<(), Error> {
        if host_key.verify(&self.intent.signing_bytes(), &self.signature) {
            Ok(())
        } else {
            Err(Error::Unauthenticated)
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkerConfig {
    pub integrated: bool,
    pub zone_domain: String,
    pub management_hostname: String,
    /// Fixed DNS target configured by the operator, such as the application Pull Zone's
    /// CDN hostname. The host cannot substitute a target.
    pub dns_target: String,
    /// Fixed application Pull Zone identifier configured by the operator.
    pub application_pull_zone_id: String,
}

impl WorkerConfig {
    pub fn validate_hostname(&self, hostname: &str) -> Result<(), Error> {
        if !valid_dns_name(&self.zone_domain)
            || !valid_dns_name(&self.management_hostname)
            || !valid_dns_name(&self.dns_target)
            || self.application_pull_zone_id.is_empty()
            || self.application_pull_zone_id.len() > MAX_ID_LEN
            || !self
                .application_pull_zone_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            || self.management_hostname == self.zone_domain
            || if self.integrated {
                self.management_hostname != format!("bunny-hole.{}", self.zone_domain)
            } else {
                self.management_hostname
                    .ends_with(&format!(".{}", self.zone_domain))
            }
        {
            return Err(Error::InvalidConfiguration);
        }
        if self.integrated {
            let label = hostname
                .strip_suffix(&format!(".{}", self.zone_domain))
                .ok_or(Error::InvalidHostname)?;
            if label.contains('.') || crate::policy::protected_http_label(label) {
                return Err(Error::InvalidHostname);
            }
        }
        if !valid_dns_name(hostname)
            || hostname == self.zone_domain
            || hostname
                .strip_suffix(&format!(".{}", self.zone_domain))
                .is_none_or(|p| p.is_empty())
            || hostname == self.management_hostname
        {
            return Err(Error::InvalidHostname);
        }
        Ok(())
    }
}

fn valid_dns_name(name: &str) -> bool {
    name.len() <= 253
        && !name.is_empty()
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn put_bytes(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

/// Authorization is queried from the host's current policy/session authority before
/// every provider write/delete and before terminal readiness. Implementations must
/// check the exact grant, route revision, and session generation in one current-state
/// read. For Release, `true` means the current desired state is still released.
pub trait Authority {
    fn current(&mut self, intent: &Intent) -> Result<bool, Error>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceKind {
    Dns,
    Hostname,
    Tls,
}

impl ResourceKind {
    const ENSURE_ORDER: [Self; 3] = [Self::Dns, Self::Hostname, Self::Tls];
    const RELEASE_ORDER: [Self; 3] = [Self::Tls, Self::Hostname, Self::Dns];
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Hostname => "hostname",
            Self::Tls => "tls",
        }
    }
}

/// An adapter must only implement these three configured resource kinds. `observe_*`
/// must establish ownership (including for ambiguous create/delete outcomes); a
/// matching hostname or DNS value alone is not proof of ownership.
pub trait Provider {
    fn observe_marker(
        &mut self,
        kind: ResourceKind,
        config: &WorkerConfig,
        intent: &Intent,
    ) -> Result<Observation, ProviderError>;
    fn observe_id(
        &mut self,
        kind: ResourceKind,
        config: &WorkerConfig,
        intent: &Intent,
        id: &str,
    ) -> Result<Observation, ProviderError>;
    fn ensure(
        &mut self,
        kind: ResourceKind,
        config: &WorkerConfig,
        intent: &Intent,
    ) -> Result<String, ProviderError>;
    fn delete(
        &mut self,
        kind: ResourceKind,
        config: &WorkerConfig,
        intent: &Intent,
        id: &str,
    ) -> Result<(), ProviderError>;
    fn verify_public(
        &mut self,
        config: &WorkerConfig,
        hostname: &str,
        should_exist: bool,
    ) -> Result<bool, ProviderError>;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Observation {
    Absent,
    Owned(String),
    Foreign,
    Ambiguous,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderError {
    Transient,
    Denied,
    InvalidResponse,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    Ready,
    Released,
    RetryAt(u64),
    Blocked,
    Quarantined,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Unauthenticated,
    InvalidConfiguration,
    InvalidHostname,
    Conflict,
    Storage,
}

/// Durable SQLite ledger, separate from host policy state. Resource IDs are committed
/// immediately after each successful/observed effect and before the next provider
/// operation. The connection is serialized because this worker is the sole ledger
/// writer.
pub struct Ledger {
    connection: Mutex<Connection>,
}

type StoredIntent = (Vec<u8>, String, String, Vec<u8>, i64, i64, i64, Vec<u8>);

impl Ledger {
    pub fn open(path: &str) -> Result<Self, Error> {
        let connection = Connection::open(path).map_err(|_| Error::Storage)?;
        Self::initialize(connection)
    }

    pub fn in_memory() -> Result<Self, Error> {
        Self::initialize(Connection::open_in_memory().map_err(|_| Error::Storage)?)
    }

    fn initialize(connection: Connection) -> Result<Self, Error> {
        connection.execute_batch(
            &format!(
                "PRAGMA journal_mode=WAL;
                 PRAGMA synchronous=FULL;
                 CREATE TABLE IF NOT EXISTS provision_intents (
                   id BLOB PRIMARY KEY CHECK(length(id)=32), route_id BLOB NOT NULL CHECK(length(route_id)=32), operation TEXT NOT NULL,
                   hostname TEXT NOT NULL, grant_id BLOB NOT NULL CHECK(length(grant_id)=16),
                   grant_revision INTEGER NOT NULL, route_revision INTEGER NOT NULL,
                   session_generation INTEGER NOT NULL, signature BLOB NOT NULL CHECK(length(signature)={SIGNATURE_LEN}),
                   state TEXT NOT NULL CHECK(state IN ('pending','ready','released','blocked','quarantined')),
                   attempts INTEGER NOT NULL DEFAULT 0, next_attempt INTEGER NOT NULL DEFAULT 0,
                   dns_id TEXT, hostname_id TEXT, tls_id TEXT
                 );
                 CREATE TABLE IF NOT EXISTS provision_routes (
                   route_id BLOB PRIMARY KEY CHECK(length(route_id)=32), grant_id BLOB NOT NULL CHECK(length(grant_id)=16),
                   hostname TEXT NOT NULL, grant_revision INTEGER NOT NULL, route_revision INTEGER NOT NULL,
                   session_generation INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','ready','releasing','released','blocked','quarantined')),
                   dns_id TEXT, hostname_id TEXT, tls_id TEXT
                 );
                 CREATE TABLE IF NOT EXISTS provision_claims (
                   route_id BLOB PRIMARY KEY CHECK(length(route_id)=32), owner BLOB NOT NULL CHECK(length(owner)=16),
                   expires_at INTEGER NOT NULL
                 );"
            )
        ).map_err(|_| Error::Storage)?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    fn admit(&self, signed: &SignedIntent) -> Result<IntentState, Error> {
        let intent = &signed.intent;
        let mut conn = self.connection.lock().map_err(|_| Error::Storage)?;
        let tx = conn.transaction().map_err(|_| Error::Storage)?;
        let existing: Option<StoredIntent> = tx.query_row(
            "SELECT route_id,operation,hostname,grant_id,grant_revision,route_revision,session_generation,signature FROM provision_intents WHERE id=?1",
            params![intent.id.as_slice()], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?))
        ).optional().map_err(|_| Error::Storage)?;
        if let Some((route_id, op, hostname, grant, gr, rr, sg, sig)) = existing {
            let same = route_id.as_slice() == intent.route_id
                && Operation::parse(&op) == Some(intent.operation)
                && hostname == intent.hostname
                && grant.as_slice() == intent.grant_id
                && u64::try_from(gr).ok() == Some(intent.grant_revision)
                && u64::try_from(rr).ok() == Some(intent.route_revision)
                && u64::try_from(sg).ok() == Some(intent.session_generation)
                && sig.as_slice() == signed.signature.as_bytes();
            if !same {
                return Err(Error::Conflict);
            }
            let state: String = tx
                .query_row(
                    "SELECT state FROM provision_intents WHERE id=?1",
                    params![intent.id.as_slice()],
                    |r| r.get(0),
                )
                .map_err(|_| Error::Storage)?;
            tx.commit().map_err(|_| Error::Storage)?;
            return IntentState::parse(&state).ok_or(Error::Storage);
        }
        let (gr, rr, sg) = (
            sql_u64(intent.grant_revision)?,
            sql_u64(intent.route_revision)?,
            sql_u64(intent.session_generation)?,
        );
        let route: Option<(Vec<u8>, String, String)> = tx
            .query_row(
                "SELECT grant_id,hostname,state FROM provision_routes WHERE route_id=?1",
                params![intent.route_id.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|_| Error::Storage)?;
        match route {
            Some((grant, hostname, state))
                if grant.as_slice() != intent.grant_id
                    || hostname != intent.hostname
                    || (intent.operation == Operation::Ensure && state == "released") =>
            {
                return Err(Error::Conflict);
            }
            Some(_) => {}
            None if intent.operation == Operation::Ensure => {
                tx.execute("INSERT INTO provision_routes (route_id,grant_id,hostname,grant_revision,route_revision,session_generation,state) VALUES (?1,?2,?3,?4,?5,?6,'pending')", params![intent.route_id.as_slice(),intent.grant_id.as_slice(),intent.hostname,gr,rr,sg]).map_err(|_| Error::Storage)?;
            }
            None => {
                tx.execute("INSERT INTO provision_routes (route_id,grant_id,hostname,grant_revision,route_revision,session_generation,state) VALUES (?1,?2,?3,?4,?5,?6,'releasing')", params![intent.route_id.as_slice(),intent.grant_id.as_slice(),intent.hostname,gr,rr,sg]).map_err(|_| Error::Storage)?;
            }
        }
        if intent.operation == Operation::Ensure {
            tx.execute("UPDATE provision_routes SET grant_revision=?2,route_revision=?3,session_generation=?4 WHERE route_id=?1 AND state IN ('pending','ready')", params![intent.route_id.as_slice(),gr,rr,sg]).map_err(|_| Error::Storage)?;
        } else {
            tx.execute("UPDATE provision_routes SET state='releasing',grant_revision=?2,route_revision=?3,session_generation=?4 WHERE route_id=?1 AND state IN ('pending','ready','releasing')", params![intent.route_id.as_slice(),gr,rr,sg]).map_err(|_| Error::Storage)?;
        }
        tx.execute("INSERT INTO provision_intents (id,route_id,operation,hostname,grant_id,grant_revision,route_revision,session_generation,signature,state) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'pending')",
            params![intent.id.as_slice(),intent.route_id.as_slice(),intent.operation.as_str(),intent.hostname,intent.grant_id.as_slice(),gr,rr,sg,signed.signature.as_bytes().as_slice()]).map_err(|_| Error::Storage)?;
        tx.commit().map_err(|_| Error::Storage)?;
        Ok(IntentState::Pending)
    }

    fn set_state(&self, id: &[u8; 32], state: IntentState) -> Result<(), Error> {
        let conn = self.connection.lock().map_err(|_| Error::Storage)?;
        conn.execute(
            "UPDATE provision_intents SET state=?2 WHERE id=?1",
            params![id.as_slice(), state.as_str()],
        )
        .map_err(|_| Error::Storage)?;
        let route_state = match state {
            IntentState::Ready => Some("ready"),
            IntentState::Released => Some("released"),
            IntentState::Blocked => Some("blocked"),
            IntentState::Quarantined => Some("quarantined"),
            IntentState::Pending => None,
        };
        if let Some(route_state) = route_state {
            conn.execute("UPDATE provision_routes SET state=?2 WHERE route_id=(SELECT route_id FROM provision_intents WHERE id=?1)", params![id.as_slice(),route_state]).map_err(|_| Error::Storage)?;
        }
        Ok(())
    }

    fn resource_id(&self, id: &[u8; 32], kind: ResourceKind) -> Result<Option<String>, Error> {
        let column = match kind {
            ResourceKind::Dns => "dns_id",
            ResourceKind::Hostname => "hostname_id",
            ResourceKind::Tls => "tls_id",
        };
        self.connection
            .lock()
            .map_err(|_| Error::Storage)?
            .query_row(
                &format!("SELECT {column} FROM provision_routes WHERE route_id=?1"),
                params![id.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| Error::Storage)?
            .ok_or(Error::Storage)
    }

    fn set_resource_id(
        &self,
        id: &[u8; 32],
        kind: ResourceKind,
        resource_id: &str,
    ) -> Result<(), Error> {
        if resource_id.is_empty()
            || resource_id.len() > MAX_ID_LEN
            || resource_id.chars().any(char::is_control)
        {
            return Err(Error::Storage);
        }
        let column = match kind {
            ResourceKind::Dns => "dns_id",
            ResourceKind::Hostname => "hostname_id",
            ResourceKind::Tls => "tls_id",
        };
        self.connection
            .lock()
            .map_err(|_| Error::Storage)?
            .execute(
                &format!("UPDATE provision_routes SET {column}=?2 WHERE route_id=?1"),
                params![id.as_slice(), resource_id],
            )
            .map_err(|_| Error::Storage)?;
        Ok(())
    }

    fn clear_resource_id(&self, id: &[u8; 32], kind: ResourceKind) -> Result<(), Error> {
        let column = match kind {
            ResourceKind::Dns => "dns_id",
            ResourceKind::Hostname => "hostname_id",
            ResourceKind::Tls => "tls_id",
        };
        self.connection
            .lock()
            .map_err(|_| Error::Storage)?
            .execute(
                &format!("UPDATE provision_routes SET {column}=NULL WHERE route_id=?1"),
                params![id.as_slice()],
            )
            .map_err(|_| Error::Storage)?;
        Ok(())
    }

    fn retry(&self, id: &[u8; 32], now: u64) -> Result<Outcome, Error> {
        let conn = self.connection.lock().map_err(|_| Error::Storage)?;
        conn.execute(
            "UPDATE provision_intents SET attempts=MIN(attempts+1,9) WHERE id=?1",
            params![id.as_slice()],
        )
        .map_err(|_| Error::Storage)?;
        let attempts: i64 = conn
            .query_row(
                "SELECT attempts FROM provision_intents WHERE id=?1",
                params![id.as_slice()],
                |r| r.get(0),
            )
            .map_err(|_| Error::Storage)?;
        let delay = 1u64
            .checked_shl(u32::try_from(attempts.saturating_sub(1)).unwrap_or(0))
            .unwrap_or(MAX_RETRY_SECONDS)
            .min(MAX_RETRY_SECONDS);
        let at = now.saturating_add(delay);
        conn.execute(
            "UPDATE provision_intents SET next_attempt=?2 WHERE id=?1",
            params![id.as_slice(), sql_u64(at)?],
        )
        .map_err(|_| Error::Storage)?;
        Ok(Outcome::RetryAt(at))
    }

    fn due(&self, id: &[u8; 32], now: u64) -> Result<bool, Error> {
        let next: i64 = self
            .connection
            .lock()
            .map_err(|_| Error::Storage)?
            .query_row(
                "SELECT next_attempt FROM provision_intents WHERE id=?1",
                params![id.as_slice()],
                |r| r.get(0),
            )
            .map_err(|_| Error::Storage)?;
        Ok(u64::try_from(next).map_err(|_| Error::Storage)? <= now)
    }

    fn next_attempt(&self, id: &[u8; 32]) -> Result<u64, Error> {
        let next: i64 = self
            .connection
            .lock()
            .map_err(|_| Error::Storage)?
            .query_row(
                "SELECT next_attempt FROM provision_intents WHERE id=?1",
                params![id.as_slice()],
                |r| r.get(0),
            )
            .map_err(|_| Error::Storage)?;
        u64::try_from(next).map_err(|_| Error::Storage)
    }

    fn claim(&self, route_id: &[u8; 32]) -> Result<Option<Claim<'_>>, Error> {
        let now = unix_now();
        let expires = sql_u64(now.saturating_add(CLAIM_LEASE_SECONDS))?;
        let mut owner = [0; 16];
        getrandom::fill(&mut owner).map_err(|_| Error::Storage)?;
        let conn = self.connection.lock().map_err(|_| Error::Storage)?;
        let changed = conn
            .execute(
                "INSERT INTO provision_claims (route_id,owner,expires_at) VALUES (?1,?2,?3)
             ON CONFLICT(route_id) DO UPDATE SET owner=excluded.owner,expires_at=excluded.expires_at
             WHERE provision_claims.expires_at <= ?4",
                params![
                    route_id.as_slice(),
                    owner.as_slice(),
                    expires,
                    sql_u64(now)?
                ],
            )
            .map_err(|_| Error::Storage)?;
        // Claim::drop acquires this same mutex. Never construct a guard
        // for an unsuccessful claim, even temporarily.
        if changed != 1 {
            return Ok(None);
        }
        Ok(Some(Claim {
            ledger: self,
            route_id: *route_id,
            owner,
        }))
    }

    /// Sanitized ledger state for operations and tests. It contains no provider secret.
    pub fn state(&self, id: &[u8; 32]) -> Result<Option<String>, Error> {
        self.connection
            .lock()
            .map_err(|_| Error::Storage)?
            .query_row(
                "SELECT state FROM provision_intents WHERE id=?1",
                params![id.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| Error::Storage)
    }

    /// Typed ledger state for state-machine dispatch.
    pub fn intent_state(&self, id: &[u8; 32]) -> Result<Option<IntentState>, Error> {
        self.state(id)?
            .map(|s| IntentState::parse(&s).ok_or(Error::Storage))
            .transpose()
    }

    /// Sanitized owned resource IDs, in DNS/hostname/TLS order.
    pub fn resource_ids(&self, route_id: &[u8; 32]) -> Result<[Option<String>; 3], Error> {
        self.connection
            .lock()
            .map_err(|_| Error::Storage)?
            .query_row(
                "SELECT dns_id,hostname_id,tls_id FROM provision_routes WHERE route_id=?1",
                params![route_id.as_slice()],
                |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?]),
            )
            .optional()
            .map_err(|_| Error::Storage)?
            .ok_or(Error::Storage)
    }
}

struct Claim<'a> {
    ledger: &'a Ledger,
    route_id: [u8; 32],
    owner: [u8; 16],
}
impl Drop for Claim<'_> {
    fn drop(&mut self) {
        if let Ok(conn) = self.ledger.connection.lock() {
            let _ = conn.execute(
                "DELETE FROM provision_claims WHERE route_id=?1 AND owner=?2",
                params![self.route_id.as_slice(), self.owner.as_slice()],
            );
        }
    }
}

impl Claim<'_> {
    /// Renew the durable route fence before each side effect and after each provider
    /// call. Provider adapters must impose a per-call deadline shorter than the claim
    /// lease so another worker cannot take over while a request is still in flight.
    fn renew(&self) -> Result<bool, Error> {
        let now = unix_now();
        let expires = sql_u64(now.saturating_add(CLAIM_LEASE_SECONDS))?;
        let conn = self.ledger.connection.lock().map_err(|_| Error::Storage)?;
        let changed = conn.execute("UPDATE provision_claims SET expires_at=?3 WHERE route_id=?1 AND owner=?2 AND expires_at>?4", params![self.route_id.as_slice(),self.owner.as_slice(),expires,sql_u64(now)?]).map_err(|_| Error::Storage)?;
        Ok(changed == 1)
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sql_u64(value: u64) -> Result<i64, Error> {
    i64::try_from(value).map_err(|_| Error::Storage)
}

/// Perform one bounded reconciliation pass. A retry result is handed back to the
/// queue scheduler; this function never sleeps or retries indefinitely.
pub fn reconcile<P: Provider, A: Authority>(
    config: &WorkerConfig,
    ledger: &Ledger,
    signed: &SignedIntent,
    host_key: &PublicKey,
    provider: &mut P,
    authority: &mut A,
    now: u64,
) -> Result<Outcome, Error> {
    signed.verify(host_key)?;
    config.validate_hostname(&signed.intent.hostname)?;
    let intent = &signed.intent;
    let Some(claim) = ledger.claim(&intent.route_id)? else {
        return Ok(Outcome::RetryAt(
            unix_now().saturating_add(CLAIM_LEASE_SECONDS),
        ));
    };
    let state = ledger.admit(signed)?;
    match state {
        IntentState::Ready
            if authority.current(intent).map_err(|_| Error::Storage)? && claim.renew()? =>
        {
            return Ok(Outcome::Ready);
        }
        IntentState::Released
            if authority.current(intent).map_err(|_| Error::Storage)? && claim.renew()? =>
        {
            return Ok(Outcome::Released);
        }
        IntentState::Ready | IntentState::Released => {
            ledger.set_state(&intent.id, IntentState::Blocked)?;
            return Ok(Outcome::Blocked);
        }
        IntentState::Quarantined => return Ok(Outcome::Quarantined),
        IntentState::Blocked => return Ok(Outcome::Blocked),
        IntentState::Pending => {}
    }
    if !ledger.due(&intent.id, now)? {
        return Ok(Outcome::RetryAt(ledger.next_attempt(&intent.id)?));
    }

    match intent.operation {
        Operation::Ensure => {
            for kind in ResourceKind::ENSURE_ORDER {
                if !authority.current(intent).map_err(|_| Error::Storage)? {
                    ledger.set_state(&intent.id, IntentState::Blocked)?;
                    return Ok(Outcome::Blocked);
                }
                let recorded = ledger.resource_id(&intent.route_id, kind)?;
                let observation = match if let Some(id) = recorded.as_deref() {
                    provider.observe_id(kind, config, intent, id)
                } else {
                    provider.observe_marker(kind, config, intent)
                } {
                    Ok(value) => value,
                    Err(error) => return provider_failure(ledger, &intent.id, now, error),
                };
                match observation {
                    Observation::Foreign | Observation::Ambiguous => {
                        ledger.set_state(&intent.id, IntentState::Quarantined)?;
                        return Ok(Outcome::Quarantined);
                    }
                    Observation::Owned(id) => {
                        if !claim.renew()? {
                            return Ok(Outcome::RetryAt(
                                unix_now().saturating_add(CLAIM_LEASE_SECONDS),
                            ));
                        }
                        ledger.set_resource_id(&intent.route_id, kind, &id)?
                    }
                    Observation::Absent => {
                        // The authorization recheck is immediately adjacent to the write.
                        if !authority.current(intent).map_err(|_| Error::Storage)? {
                            ledger.set_state(&intent.id, IntentState::Blocked)?;
                            return Ok(Outcome::Blocked);
                        }
                        if !claim.renew()? {
                            return Ok(Outcome::RetryAt(
                                unix_now().saturating_add(CLAIM_LEASE_SECONDS),
                            ));
                        }
                        match provider.ensure(kind, config, intent) {
                            Ok(id) => {
                                if !claim.renew()? {
                                    return Ok(Outcome::RetryAt(
                                        unix_now().saturating_add(CLAIM_LEASE_SECONDS),
                                    ));
                                }
                                ledger.set_resource_id(&intent.route_id, kind, &id)?
                            }
                            Err(error) => {
                                // Resolve timeout-after-success by reading the provider back.
                                match provider.observe_marker(kind, config, intent) {
                                    Ok(Observation::Owned(id)) => {
                                        if !claim.renew()? {
                                            return Ok(Outcome::RetryAt(
                                                unix_now().saturating_add(CLAIM_LEASE_SECONDS),
                                            ));
                                        }
                                        ledger.set_resource_id(&intent.route_id, kind, &id)?
                                    }
                                    Ok(Observation::Absent) => {
                                        return provider_failure(ledger, &intent.id, now, error);
                                    }
                                    Ok(Observation::Foreign | Observation::Ambiguous) | Err(_) => {
                                        ledger.set_state(&intent.id, IntentState::Quarantined)?;
                                        return Ok(Outcome::Quarantined);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if !claim.renew()? {
                return Ok(Outcome::RetryAt(
                    unix_now().saturating_add(CLAIM_LEASE_SECONDS),
                ));
            }
            if !authority.current(intent).map_err(|_| Error::Storage)? {
                ledger.set_state(&intent.id, IntentState::Blocked)?;
                return Ok(Outcome::Blocked);
            }
            match provider.verify_public(config, &intent.hostname, true) {
                Ok(true) => {
                    ledger.set_state(&intent.id, IntentState::Ready)?;
                    Ok(Outcome::Ready)
                }
                Ok(false) => ledger.retry(&intent.id, now),
                Err(error) => provider_failure(ledger, &intent.id, now, error),
            }
        }
        Operation::Release => {
            for kind in ResourceKind::RELEASE_ORDER {
                let Some(id) = ledger.resource_id(&intent.route_id, kind)? else {
                    continue;
                };
                if !authority.current(intent).map_err(|_| Error::Storage)? {
                    ledger.set_state(&intent.id, IntentState::Blocked)?;
                    return Ok(Outcome::Blocked);
                }
                match provider.observe_id(kind, config, intent, &id) {
                    Err(error) => return provider_failure(ledger, &intent.id, now, error),
                    Ok(Observation::Foreign | Observation::Ambiguous) => {
                        ledger.set_state(&intent.id, IntentState::Quarantined)?;
                        return Ok(Outcome::Quarantined);
                    }
                    Ok(Observation::Absent) => {
                        if !claim.renew()? {
                            return Ok(Outcome::RetryAt(
                                unix_now().saturating_add(CLAIM_LEASE_SECONDS),
                            ));
                        }
                        ledger.clear_resource_id(&intent.route_id, kind)?
                    }
                    Ok(Observation::Owned(_)) => {
                        if !authority.current(intent).map_err(|_| Error::Storage)? {
                            ledger.set_state(&intent.id, IntentState::Blocked)?;
                            return Ok(Outcome::Blocked);
                        }
                        if !claim.renew()? {
                            return Ok(Outcome::RetryAt(
                                unix_now().saturating_add(CLAIM_LEASE_SECONDS),
                            ));
                        }
                        match provider.delete(kind, config, intent, &id) {
                            Ok(()) => {
                                if !claim.renew()? {
                                    return Ok(Outcome::RetryAt(
                                        unix_now().saturating_add(CLAIM_LEASE_SECONDS),
                                    ));
                                }
                                ledger.clear_resource_id(&intent.route_id, kind)?
                            }
                            Err(error) => match provider.observe_id(kind, config, intent, &id) {
                                Ok(Observation::Absent) => {
                                    if !claim.renew()? {
                                        return Ok(Outcome::RetryAt(
                                            unix_now().saturating_add(CLAIM_LEASE_SECONDS),
                                        ));
                                    }
                                    ledger.clear_resource_id(&intent.route_id, kind)?
                                }
                                Ok(Observation::Owned(_)) => {
                                    return provider_failure(ledger, &intent.id, now, error);
                                }
                                Ok(Observation::Foreign | Observation::Ambiguous) | Err(_) => {
                                    ledger.set_state(&intent.id, IntentState::Quarantined)?;
                                    return Ok(Outcome::Quarantined);
                                }
                            },
                        }
                    }
                }
            }
            if !claim.renew()? {
                return Ok(Outcome::RetryAt(
                    unix_now().saturating_add(CLAIM_LEASE_SECONDS),
                ));
            }
            if !authority.current(intent).map_err(|_| Error::Storage)? {
                ledger.set_state(&intent.id, IntentState::Blocked)?;
                return Ok(Outcome::Blocked);
            }
            match provider.verify_public(config, &intent.hostname, false) {
                Ok(true) => {
                    ledger.set_state(&intent.id, IntentState::Released)?;
                    Ok(Outcome::Released)
                }
                Ok(false) => ledger.retry(&intent.id, now),
                Err(error) => provider_failure(ledger, &intent.id, now, error),
            }
        }
    }
}

fn provider_failure(
    ledger: &Ledger,
    id: &[u8; 32],
    now: u64,
    error: ProviderError,
) -> Result<Outcome, Error> {
    match error {
        ProviderError::Transient => ledger.retry(id, now),
        ProviderError::Denied => {
            ledger.set_state(id, IntentState::Blocked)?;
            Ok(Outcome::Blocked)
        }
        ProviderError::InvalidResponse => {
            ledger.set_state(id, IntentState::Quarantined)?;
            Ok(Outcome::Quarantined)
        }
    }
}
