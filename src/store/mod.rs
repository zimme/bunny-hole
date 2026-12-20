//! Durable host policy in SQLite. One [`Store`] value is the single writer: it owns
//! the only connection, holds SQLite's exclusive lock for its lifetime (taken by an
//! `EXCLUSIVE` opening transaction), and runs every mutation in an `IMMEDIATE`
//! transaction. A second opener waits at most the bounded
//! busy timeout and then fails with [`StoreError::Busy`].
//!
//! Migrations are versioned with `PRAGMA user_version` and applied together with the
//! version bump in one transaction. A database newer than this build is refused.

mod enrollment;

pub use enrollment::{
    EnrollmentError, EnrollmentStatus, EnrollmentView, MAX_PENDING, PENDING_LIFETIME,
};

use std::fmt;
#[cfg(unix)]
use std::fs::{DirBuilder, OpenOptions};
use std::io::ErrorKind;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, TransactionBehavior};

use crate::identity::{self, Entropy, HostIdentity, IdentityError, PublicKey};

pub const DATABASE_FILE: &str = "host.sqlite3";
pub const DEFAULT_BUSY_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_BUSY_TIMEOUT: Duration = Duration::from_secs(30);

/// Ordered schema migrations; index `i` upgrades `user_version` `i` to `i + 1`.
/// Append only. Later owners (A03, A04, A06) add their tables here.
const MIGRATIONS: &[&str] = &[
    include_str!("v1.sql"),
    include_str!("v2.sql"),
    include_str!("v3.sql"),
    include_str!("v4.sql"),
    include_str!("v5.sql"),
    include_str!("v6.sql"),
    include_str!("v7.sql"),
    include_str!("v8.sql"),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreError {
    /// Another writer holds the database beyond the busy timeout.
    Busy,
    /// The database belongs to a different host signing key.
    IdentityMismatch,
    /// The database schema is newer than this build.
    UnsupportedSchema,
    ForeignKeysUnavailable,
    /// The database file is readable or writable by other users.
    InsecurePermissions,
    /// A schema constraint rejected a write.
    Constraint,
    /// Any other SQLite failure. Messages are dropped: they may quote values.
    Database,
    Io(ErrorKind),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy => f.write_str("database is owned by another writer"),
            Self::IdentityMismatch => f.write_str("database belongs to another host identity"),
            Self::UnsupportedSchema => f.write_str("database schema is newer than this build"),
            Self::ForeignKeysUnavailable => f.write_str("foreign key enforcement unavailable"),
            Self::InsecurePermissions => f.write_str("database must not be accessible to others"),
            Self::Constraint => f.write_str("database constraint violated"),
            Self::Database => f.write_str("database operation failed"),
            Self::Io(kind) => write!(f, "database I/O failed: {kind}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(error: rusqlite::Error) -> Self {
        match error.sqlite_error_code() {
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => Self::Busy,
            Some(ErrorCode::ConstraintViolation) => Self::Constraint,
            _ => Self::Database,
        }
    }
}

/// The single durable policy writer.
#[derive(Debug)]
pub struct Store {
    conn: Connection,
    host: PublicKey,
}

/// A running `IMMEDIATE` transaction. Commit happens only when the closure passed
/// to [`Store::transaction`] returns `Ok`; any error or panic rolls back.
pub struct Tx<'a>(rusqlite::Transaction<'a>);

impl Tx<'_> {
    pub(crate) fn connection(&self) -> &Connection {
        &self.0
    }
}

impl Store {
    /// Open or create the database bound to `host`.
    pub fn open(path: &Path, host: &PublicKey, busy: Duration) -> Result<Self, StoreError> {
        // Pre-create privately; SQLite gives journal files the database's mode.
        #[cfg(unix)]
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| StoreError::Io(e.kind()))?;
        #[cfg(unix)]
        let mode = file
            .metadata()
            .map_err(|e| StoreError::Io(e.kind()))?
            .mode();
        #[cfg(unix)]
        if mode & 0o007 != 0 {
            return Err(StoreError::InsecurePermissions);
        }
        #[cfg(not(unix))]
        let file = crate::fs_private::open_private_file(path, true, true, false)
            .map_err(|e| StoreError::Io(e.kind()))?;
        drop(file);
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(busy.min(MAX_BUSY_TIMEOUT))?;
        // Locking stays NORMAL until this opener owns the write lock: in EXCLUSIVE
        // mode SQLite keeps the SHARED lock a waiting opener acquired, so concurrent
        // first starts could block each other's commit until every one timed out.
        conn.execute_batch(
            "PRAGMA foreign_keys = ON; PRAGMA recursive_triggers = ON;
             PRAGMA synchronous = FULL;",
        )?;
        let enforced: i64 = conn.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;
        if enforced != 1 {
            return Err(StoreError::ForeignKeysUnavailable);
        }
        let mut store = Self {
            conn,
            host: host.clone(),
        };
        store.bootstrap(|tx| {
            let conn = tx.connection();
            // The exclusive lock is already held; keep it after commit for the
            // lifetime of this connection.
            conn.execute_batch("PRAGMA locking_mode = EXCLUSIVE;")?;
            let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
            let version = usize::try_from(version).map_err(|_| StoreError::UnsupportedSchema)?;
            if version > MIGRATIONS.len() {
                return Err(StoreError::UnsupportedSchema);
            }
            for (index, migration) in MIGRATIONS.iter().enumerate().skip(version) {
                conn.execute_batch(migration)?;
                conn.pragma_update(None, "user_version", index as i64 + 1)?;
            }
            let bound: Option<Vec<u8>> = conn
                .query_row("SELECT public_key FROM host_identity", [], |r| r.get(0))
                .optional()?;
            match bound {
                Some(key) if key == host.as_bytes() => Ok(()),
                Some(_) => Err(StoreError::IdentityMismatch),
                None => {
                    conn.execute(
                        "INSERT INTO host_identity (singleton, public_key) VALUES (1, ?1)",
                        [host.as_bytes().as_slice()],
                    )?;
                    Ok(())
                }
            }
        })?;
        Ok(store)
    }

    pub fn host_key(&self) -> &PublicKey {
        &self.host
    }

    pub fn schema_version(&self) -> Result<u32, StoreError> {
        let version: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?;
        u32::try_from(version).map_err(|_| StoreError::UnsupportedSchema)
    }

    /// Run `f` in one `IMMEDIATE` transaction. This is the only write path; later
    /// owners recheck authorization inside the same closure that writes.
    pub fn transaction<T, E: From<StoreError>>(
        &mut self,
        f: impl FnOnce(&Tx<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StoreError::from)?;
        let tx = Tx(tx);
        let value = f(&tx)?;
        tx.0.commit().map_err(StoreError::from)?;
        Ok(value)
    }

    /// The opening transaction: `EXCLUSIVE` from its first statement, so migrations
    /// and the identity binding run while every other opener is locked out.
    fn bootstrap(
        &mut self,
        f: impl FnOnce(&Tx<'_>) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let tx = Tx(self
            .conn
            .transaction_with_behavior(TransactionBehavior::Exclusive)?);
        f(&tx)?;
        tx.0.commit()?;
        Ok(())
    }

    pub(crate) fn reader(&self) -> &Connection {
        &self.conn
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootstrapError {
    Identity(IdentityError),
    /// A database exists but its signing identity does not. Never regenerated.
    MissingIdentityBesideDatabase,
    /// The state directory is a symlink, not a directory, or writable by others.
    InsecureStateDir,
    Store(StoreError),
    Io(ErrorKind),
}

impl fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity(e) => e.fmt(f),
            Self::MissingIdentityBesideDatabase => {
                f.write_str("host identity is missing beside an existing database")
            }
            Self::InsecureStateDir => {
                f.write_str("state directory must be a directory not writable by others")
            }
            Self::Store(e) => e.fmt(f),
            Self::Io(kind) => write!(f, "state directory I/O failed: {kind}"),
        }
    }
}

impl std::error::Error for BootstrapError {}

/// Host identity and its bound policy store.
#[derive(Debug)]
pub struct HostState {
    pub identity: HostIdentity,
    pub store: Store,
}

/// Startup order: private state directory, identity (created only when no database
/// exists yet), then the database bound to that identity.
pub fn open_host_state(
    state_dir: &Path,
    entropy: &mut dyn Entropy,
    busy: Duration,
) -> Result<HostState, BootstrapError> {
    #[cfg(unix)]
    {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(state_dir)
            .map_err(|e| BootstrapError::Io(e.kind()))?;
        let dir = std::fs::symlink_metadata(state_dir).map_err(|e| BootstrapError::Io(e.kind()))?;
        if !dir.file_type().is_dir() || dir.mode() & 0o022 != 0 {
            return Err(BootstrapError::InsecureStateDir);
        }
    }
    #[cfg(not(unix))]
    crate::fs_private::ensure_private_dir(state_dir, true)
        .map_err(|e| BootstrapError::Io(e.kind()))?;
    let database = state_dir.join(DATABASE_FILE);
    let database_exists = match std::fs::symlink_metadata(&database) {
        Ok(_) => true,
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => return Err(BootstrapError::Io(e.kind())),
    };
    let identity =
        identity::load_or_create(state_dir, entropy, !database_exists).map_err(|e| match e {
            IdentityError::Missing => BootstrapError::MissingIdentityBesideDatabase,
            other => BootstrapError::Identity(other),
        })?;
    let store =
        Store::open(&database, &identity.public_key(), busy).map_err(BootstrapError::Store)?;
    Ok(HostState { identity, store })
}
