//! Declarative route input and delta planning for Compose and Gateway API sources.
//!
//! Discovery is deliberately tri-state. Only a complete authoritative snapshot may
//! remove a route. Adapters produce canonical commands; an injected executor owns
//! all host and daemon effects.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
};

pub mod compose;
pub mod kubernetes;
pub mod status;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Adapter {
    Compose,
    Kubernetes,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "lowercase", deny_unknown_fields)]
pub enum Binding {
    Http { hostname: String },
    Tcp { public_port: Option<u16> },
    Udp { public_port: Option<u16> },
}

/// Canonical declaration accepted by the controller layer. Destination is always
/// explicit, persistence is always true, and private-network use needs both the
/// resource's opt-in and an independently supplied grant decision.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteDeclaration {
    pub binding: Binding,
    pub destination: SocketAddr,
    pub private_network: bool,
    pub persistent: bool,
}

impl RouteDeclaration {
    pub fn validate(&self, private_granted: bool) -> Result<(), Error> {
        if !self.persistent || self.destination.port() == 0 {
            return Err(Error::InvalidRoute);
        }
        let valid_binding = match &self.binding {
            Binding::Http { hostname } => valid_hostname(hostname),
            Binding::Tcp { public_port } | Binding::Udp { public_port } => {
                public_port.is_none_or(|port| port != 0)
            }
        };
        if !valid_binding {
            return Err(Error::InvalidRoute);
        }
        let loopback = self.destination.ip().is_loopback();
        if self.private_network {
            if loopback
                || !private_granted
                || !matches!(self.destination.ip(), std::net::IpAddr::V4(ip) if ip.is_private())
            {
                return Err(Error::PrivateNetworkDenied);
            }
        } else if self.destination.ip() != std::net::Ipv4Addr::LOCALHOST {
            return Err(Error::PrivateNetworkConsentRequired);
        }
        Ok(())
    }
}

fn valid_hostname(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').count() >= 2
        && !name
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit()))
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteKey {
    pub adapter: Adapter,
    pub scope_id: String,
    pub resource_uid: String,
    pub route_name: String,
}

/// Operator-owned private network permission for a single exact route.
pub type PrivateRoutes = BTreeMap<RouteKey, RouteDeclaration>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateRoute {
    key: RouteKey,
    route: RouteDeclaration,
}

pub fn load_private_routes(
    path: &std::path::Path,
    adapter: Adapter,
    scope: &str,
) -> Result<PrivateRoutes, &'static str> {
    use std::{
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };

    const LIMIT: u64 = 256 * 1024;
    if !path.is_absolute() {
        return Err("private route configuration path must be absolute");
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| "private route configuration unavailable")?;
    let meta = file
        .metadata()
        .map_err(|_| "private route configuration unavailable")?;
    if !meta.is_file()
        || meta.mode() & 0o7777 != 0o600
        || Some(meta.uid()) != crate::identity::effective_uid()
        || meta.len() > LIMIT
    {
        return Err("private route configuration permissions or size invalid");
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "private route configuration unavailable")?;
    if bytes.len() as u64 > LIMIT {
        return Err("private route configuration exceeds size limit");
    }
    let entries: Vec<PrivateRoute> =
        serde_json::from_slice(&bytes).map_err(|_| "private route configuration malformed")?;
    let mut routes = BTreeMap::new();
    for PrivateRoute { key, route } in entries {
        if key.adapter != adapter
            || key.scope_id != scope
            || key.resource_uid.is_empty()
            || key.route_name.is_empty()
            || !route.private_network
            || matches!(
                route.binding,
                Binding::Tcp { public_port: None } | Binding::Udp { public_port: None }
            )
            || route.validate(true).is_err()
        {
            return Err("private route configuration entry invalid");
        }
        if routes.insert(key, route).is_some() {
            return Err("private route configuration has duplicate identity");
        }
    }
    Ok(routes)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerCommand {
    pub key: RouteKey,
    /// Compose config revision or Kubernetes generation. Must increase on change.
    pub revision: u64,
    /// Stable host operation ID; the host treats identical IDs with different
    /// contents as a conflict.
    pub operation_id: String,
    /// Journal-only revision used for the operation when a later discovery
    /// generation leaves the exact route unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    operation_revision: Option<u64>,
    /// The API projection intentionally contains only route fields it accepts.
    pub route: RouteDeclaration,
}

pub fn operation_id(key: &RouteKey, revision: u64, route: &RouteDeclaration) -> String {
    let mut hash = Sha256::new();
    hash.update(b"bunny-hole-controller-operation-v1\0");
    hash.update(match key.adapter {
        Adapter::Compose => b"compose".as_slice(),
        Adapter::Kubernetes => b"kubernetes".as_slice(),
    });
    for field in [&key.scope_id, &key.resource_uid, &key.route_name] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
    hash.update(revision.to_be_bytes());
    hash.update(serde_json::to_vec(route).unwrap_or_default());
    let digest = hash.finalize();
    let id = digest[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    format!("op_{id}")
}

impl ControllerCommand {
    pub fn new(key: RouteKey, revision: u64, route: RouteDeclaration) -> Self {
        let operation_id = operation_id(&key, revision, &route);
        Self {
            key,
            revision,
            operation_id,
            operation_revision: None,
            route,
        }
    }
}

/// A failed or malformed list is distinct from a successful empty list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Snapshot<T> {
    Complete(Vec<T>),
    /// Complete lists prove these specific policy withdrawals. Never infer
    /// that an unrelated absent command should be pruned from this variant.
    Restricted {
        items: Vec<T>,
        withdrawn: BTreeMap<RouteKey, u64>,
    },
    Partial {
        items: Vec<T>,
        errors: Vec<String>,
    },
    Unavailable(String),
}

impl<T> Snapshot<T> {
    pub fn items(&self) -> &[T] {
        match self {
            Self::Complete(items)
            | Self::Restricted { items, .. }
            | Self::Partial { items, .. } => items,
            Self::Unavailable(_) => &[],
        }
    }
    pub fn authoritative(&self) -> bool {
        matches!(self, Self::Complete(_))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApplyState {
    Pending,
    Active,
    Denied,
}

pub trait Executor {
    type Failure;
    fn apply(&mut self, command: &ControllerCommand) -> Result<ApplyState, Self::Failure>;
    fn remove(&mut self, command: &ControllerCommand) -> Result<(), Self::Failure>;
    fn replace(
        &mut self,
        _old: &ControllerCommand,
        _new: &ControllerCommand,
    ) -> Option<Result<ApplyState, Self::Failure>> {
        None
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidRoute,
    PrivateNetworkConsentRequired,
    PrivateNetworkDenied,
    ScopeMismatch,
    InvalidIdentity,
    StaleRevision,
    RevisionConflict,
    InvalidSnapshot(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Condition {
    Accepted,
    PendingApproval,
    Denied,
    Degraded,
    Programmed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Outcome {
    pub key: RouteKey,
    pub condition: Condition,
    pub message: &'static str,
}

/// In-memory applied intent cache. Callers must persist this cache or rebuild it
/// from authoritative daemon state before enabling deletion after controller restart.
#[derive(Default)]
pub struct Reconciler {
    applied: BTreeMap<RouteKey, ControllerCommand>,
    compose_revision: u64,
}

impl Reconciler {
    pub fn from_state(commands: Vec<ControllerCommand>) -> Result<Self, Error> {
        let mut state = Self::default();
        for command in commands {
            let operation_revision = command.operation_revision.unwrap_or(command.revision);
            if operation_revision == 0
                || operation_revision > command.revision
                || command.operation_id
                    != operation_id(&command.key, operation_revision, &command.route)
            {
                return Err(Error::InvalidSnapshot("controller journal invalid".into()));
            }
            if command.key.adapter == Adapter::Compose {
                state.compose_revision = state.compose_revision.max(command.revision);
            }
            if state.applied.insert(command.key.clone(), command).is_some() {
                return Err(Error::InvalidSnapshot("controller journal invalid".into()));
            }
        }
        Ok(state)
    }

    pub fn state(&self) -> Vec<ControllerCommand> {
        self.applied.values().cloned().collect()
    }

    pub fn reconcile<E: Executor>(
        &mut self,
        expected_scope: &str,
        snapshot: Snapshot<ControllerCommand>,
        private_grants: &PrivateRoutes,
        executor: &mut E,
    ) -> Vec<Outcome> {
        self.reconcile_inner(expected_scope, snapshot, private_grants, executor, None)
    }

    pub fn reconcile_durable<E: Executor>(
        &mut self,
        expected_scope: &str,
        snapshot: Snapshot<ControllerCommand>,
        private_grants: &PrivateRoutes,
        executor: &mut E,
        journal_path: &std::path::Path,
    ) -> Vec<Outcome> {
        self.reconcile_inner(
            expected_scope,
            snapshot,
            private_grants,
            executor,
            Some(journal_path),
        )
    }

    fn reconcile_inner<E: Executor>(
        &mut self,
        expected_scope: &str,
        snapshot: Snapshot<ControllerCommand>,
        private_grants: &PrivateRoutes,
        executor: &mut E,
        journal_path: Option<&std::path::Path>,
    ) -> Vec<Outcome> {
        let mut prune_safe = snapshot.authoritative();
        let mut outcomes = Vec::new();
        let mut seen = BTreeMap::<RouteKey, ControllerCommand>::new();
        let mut identities = BTreeSet::new();
        let mut bindings = BTreeMap::<Binding, Vec<RouteKey>>::new();
        for command in snapshot.items() {
            let key = &command.key;
            let failure = if key.scope_id != expected_scope {
                Some((Condition::Denied, "scope mismatch"))
            } else if key.resource_uid.is_empty()
                || key.route_name.is_empty()
                || command.revision == 0
            {
                Some((Condition::Denied, "invalid resource identity"))
            } else if command.operation_revision.is_some()
                || command.operation_id != operation_id(key, command.revision, &command.route)
            {
                Some((Condition::Denied, "invalid operation identity"))
            } else if command
                .route
                .validate(private_grants.get(key) == Some(&command.route))
                .is_err()
            {
                Some((Condition::Denied, "route rejected by local policy"))
            } else {
                None
            };
            if let Some((condition, message)) = failure {
                outcomes.push(Outcome {
                    key: key.clone(),
                    condition,
                    message,
                });
                prune_safe = false;
                continue;
            }
            if !identities.insert(key.clone()) {
                outcomes.push(Outcome {
                    key: key.clone(),
                    condition: Condition::Denied,
                    message: "duplicate route identity",
                });
                seen.remove(key);
                prune_safe = false;
                continue;
            }
            seen.insert(key.clone(), command.clone());
            bindings
                .entry(command.route.binding.clone())
                .or_default()
                .push(key.clone());
        }
        for conflict in bindings.values().filter(|keys| keys.len() > 1) {
            prune_safe = false;
            for key in conflict {
                seen.remove(key);
                outcomes.push(Outcome {
                    key: key.clone(),
                    condition: Condition::Denied,
                    message: "duplicate public binding",
                });
            }
        }
        for (key, observed) in &seen {
            let mut command = observed.clone();
            if let Some(old) = self.applied.get(key) {
                if command.revision < old.revision {
                    outcomes.push(Outcome {
                        key: key.clone(),
                        condition: Condition::Degraded,
                        message: "stale revision",
                    });
                    prune_safe = false;
                    continue;
                }
                if command.revision == old.revision && command.route != old.route {
                    outcomes.push(Outcome {
                        key: key.clone(),
                        condition: Condition::Denied,
                        message: "revision conflict",
                    });
                    prune_safe = false;
                    continue;
                }
                if command.revision > old.revision && command.route != old.route {
                    let same_http_binding = old.route.persistent
                        && command.route.persistent
                        && matches!(
                            (&old.route.binding, &command.route.binding),
                            (
                                Binding::Http { hostname: old_host },
                                Binding::Http { hostname: new_host }
                            ) if old_host == new_host
                        );
                    if same_http_binding && let Some(result) = executor.replace(old, &command) {
                        match result {
                            Ok(ApplyState::Active) => {
                                let previous = self.applied.insert(key.clone(), command.clone());
                                let previous_revision = self.compose_revision;
                                if key.adapter == Adapter::Compose {
                                    self.compose_revision =
                                        self.compose_revision.max(command.revision);
                                }
                                if journal_path
                                    .is_some_and(|path| save_journal(path, self).is_err())
                                {
                                    self.compose_revision = previous_revision;
                                    if let Some(old) = previous {
                                        self.applied.insert(key.clone(), old);
                                    }
                                    prune_safe = false;
                                    outcomes.push(Outcome {
                                        key: key.clone(),
                                        condition: Condition::Degraded,
                                        message: "controller journal unavailable",
                                    });
                                } else {
                                    outcomes.push(Outcome {
                                        key: key.clone(),
                                        condition: Condition::Programmed,
                                        message: "route replaced atomically",
                                    });
                                }
                            }
                            Ok(ApplyState::Pending) => {
                                prune_safe = false;
                                outcomes.push(Outcome {
                                    key: key.clone(),
                                    condition: Condition::PendingApproval,
                                    message: "awaiting owner approval",
                                });
                            }
                            Ok(ApplyState::Denied) => {
                                prune_safe = false;
                                outcomes.push(Outcome {
                                    key: key.clone(),
                                    condition: Condition::Denied,
                                    message: "route replacement denied by host policy",
                                });
                            }
                            Err(_) => {
                                prune_safe = false;
                                outcomes.push(Outcome {
                                    key: key.clone(),
                                    condition: Condition::Degraded,
                                    message: "route replacement unavailable",
                                });
                            }
                        }
                        continue;
                    }
                    outcomes.push(Outcome {
                        key: key.clone(),
                        condition: Condition::Denied,
                        message: "route replacement requires host atomic swap",
                    });
                    prune_safe = false;
                    continue;
                }
                let revision = old.operation_revision.unwrap_or(old.revision);
                command.operation_id.clone_from(&old.operation_id);
                command.operation_revision = (revision != command.revision).then_some(revision);
            }
            // Write intent before the host side effect. A crash or uncertain reply
            // retries the same stable operation ID from this journal.
            let journal_changed = self.applied.get(key) != Some(&command);
            let previous = self.applied.insert(key.clone(), command.clone());
            let previous_revision = self.compose_revision;
            if key.adapter == Adapter::Compose {
                self.compose_revision = self.compose_revision.max(command.revision);
            }
            if journal_changed && journal_path.is_some_and(|path| save_journal(path, self).is_err())
            {
                self.compose_revision = previous_revision;
                if let Some(old) = previous {
                    self.applied.insert(key.clone(), old);
                } else {
                    self.applied.remove(key);
                }
                prune_safe = false;
                outcomes.push(Outcome {
                    key: key.clone(),
                    condition: Condition::Degraded,
                    message: "controller journal unavailable",
                });
                continue;
            }
            match executor.apply(&command) {
                Ok(ApplyState::Pending) => {
                    outcomes.push(Outcome {
                        key: key.clone(),
                        condition: Condition::PendingApproval,
                        message: "awaiting owner approval",
                    });
                }
                Ok(ApplyState::Active) => {
                    outcomes.push(Outcome {
                        key: key.clone(),
                        condition: Condition::Programmed,
                        message: "route request accepted",
                    });
                }
                Ok(ApplyState::Denied) => outcomes.push(Outcome {
                    key: key.clone(),
                    condition: Condition::Denied,
                    message: "route denied by host policy",
                }),
                Err(_) => {
                    prune_safe = false;
                    outcomes.push(Outcome {
                        key: key.clone(),
                        condition: Condition::Degraded,
                        message: "route request unavailable",
                    });
                }
            }
        }
        // Partial results may update or add observed desired routes, but never prune.
        let revoked = |key: &RouteKey| {
            matches!(&snapshot, Snapshot::Restricted{withdrawn,..}
            if key.adapter==Adapter::Kubernetes && withdrawn.get(key).is_some_and(|generation|
                self.applied.get(key).is_some_and(|old| *generation >= old.revision)))
        };
        if prune_safe || matches!(&snapshot, Snapshot::Restricted { .. }) {
            let absent: Vec<_> = self
                .applied
                .keys()
                .filter(|key| {
                    key.scope_id == expected_scope
                        && !seen.contains_key(*key)
                        && (prune_safe || revoked(key))
                })
                .cloned()
                .collect();
            for key in absent {
                let old = self
                    .applied
                    .get(&key)
                    .expect("key came from applied map")
                    .clone();
                match executor.remove(&old) {
                    Ok(()) => {
                        self.applied.remove(&key);
                        if journal_path.is_some_and(|path| save_journal(path, self).is_err()) {
                            outcomes.push(Outcome {
                                key,
                                condition: Condition::Degraded,
                                message: "controller journal unavailable",
                            });
                        }
                    }
                    Err(_) => outcomes.push(Outcome {
                        key,
                        condition: Condition::Degraded,
                        message: "route removal unavailable",
                    }),
                }
            }
        } else {
            outcomes.push(Outcome {
                key: RouteKey {
                    adapter: Adapter::Compose,
                    scope_id: expected_scope.into(),
                    resource_uid: "snapshot".into(),
                    route_name: "discovery".into(),
                },
                condition: Condition::Degraded,
                message: "discovery incomplete; retained existing routes",
            });
        }
        if let Snapshot::Restricted { withdrawn, .. } = &snapshot {
            for (key, generation) in withdrawn {
                if key.scope_id == expected_scope
                    && key.adapter == Adapter::Kubernetes
                    && !self.applied.contains_key(key)
                    && !seen.contains_key(key)
                    && *generation > 0
                    && !outcomes.iter().any(|o| o.key == *key)
                {
                    outcomes.push(Outcome {
                        key: key.clone(),
                        condition: Condition::Denied,
                        message: "Gateway policy withdrawn",
                    });
                }
            }
        }
        outcomes
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u8,
    commands: Vec<ControllerCommand>,
    #[serde(default)]
    compose_revision: u64,
}

/// Load the private controller journal. Any corruption is an error, never an empty
/// state, because an empty fallback could turn discovery into unintended deletion.
pub fn load_journal(path: &std::path::Path) -> Result<Reconciler, &'static str> {
    use std::{
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let parent = path.parent().ok_or("invalid controller state path")?;
    let dir = std::fs::symlink_metadata(parent).map_err(|_| "controller state unavailable")?;
    if !dir.is_dir()
        || dir.file_type().is_symlink()
        || dir.mode() & 0o077 != 0
        || Some(dir.uid()) != crate::identity::effective_uid()
    {
        return Err("controller state permissions invalid");
    }
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Reconciler::default());
        }
        Err(_) => return Err("controller state unavailable"),
    };
    let meta = file
        .metadata()
        .map_err(|_| "controller state unavailable")?;
    if !meta.is_file()
        || meta.mode() & 0o077 != 0
        || Some(meta.uid()) != crate::identity::effective_uid()
        || meta.len() > 2 * 1024 * 1024
    {
        return Err("controller state permissions invalid");
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(2 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "controller state unavailable")?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Err("controller state too large");
    }
    let journal: Journal =
        serde_json::from_slice(&bytes).map_err(|_| "controller state malformed")?;
    if journal.version != 1 {
        return Err("controller state version unsupported");
    }
    let mut state =
        Reconciler::from_state(journal.commands).map_err(|_| "controller state malformed")?;
    state.compose_revision = state.compose_revision.max(journal.compose_revision);
    Ok(state)
}

pub fn save_journal(path: &std::path::Path, state: &Reconciler) -> Result<(), &'static str> {
    use std::{
        io::Write,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let parent = path.parent().ok_or("invalid controller state path")?;
    let dir = std::fs::symlink_metadata(parent).map_err(|_| "controller state unavailable")?;
    if !dir.is_dir()
        || dir.file_type().is_symlink()
        || dir.mode() & 0o077 != 0
        || Some(dir.uid()) != crate::identity::effective_uid()
    {
        return Err("controller state permissions invalid");
    }
    let data = serde_json::to_vec(&Journal {
        version: 1,
        commands: state.state(),
        compose_revision: state.compose_revision,
    })
    .map_err(|_| "controller state encoding failed")?;
    if data.len() > 2 * 1024 * 1024 {
        return Err("controller state too large");
    }
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| "controller state entropy unavailable")?;
    let suffix = random
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let temp = parent.join(format!(".controller-state-{suffix}"));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .map_err(|_| "controller state unavailable")?;
    let result = (|| -> std::io::Result<()> {
        file.write_all(&data)?;
        file.sync_all()?;
        std::fs::rename(&temp, path)?;
        std::fs::File::open(parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(temp);
    }
    result.map_err(|_| "controller state unavailable")
}

/// Acquire a process-wide per-scope lock. Hold the returned file for the controller's
/// lifetime; atomic journal replacement means locking the journal inode itself is not
/// sufficient.
pub fn lock_journal(path: &std::path::Path) -> Result<std::fs::File, &'static str> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let parent = path.parent().ok_or("invalid controller state path")?;
    let dir = std::fs::symlink_metadata(parent).map_err(|_| "controller state unavailable")?;
    if !dir.is_dir()
        || dir.file_type().is_symlink()
        || dir.mode() & 0o077 != 0
        || Some(dir.uid()) != crate::identity::effective_uid()
    {
        return Err("controller state permissions invalid");
    }
    let lock_path = path.with_extension("lock");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|_| "controller lock unavailable")?;
    let meta = file.metadata().map_err(|_| "controller lock unavailable")?;
    if !meta.is_file()
        || meta.mode() & 0o077 != 0
        || Some(meta.uid()) != crate::identity::effective_uid()
    {
        return Err("controller lock permissions invalid");
    }
    file.try_lock().map_err(|_| "controller already running")?;
    Ok(file)
}

pub fn run_json_command(program: &str, args: &[&str]) -> Result<serde_json::Value, String> {
    use std::{
        io::Read,
        process::Stdio,
        time::{Duration, Instant},
    };
    const LIMIT: u64 = 2 * 1024 * 1024;
    let mut child = std::process::Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "discovery command unavailable".to_owned())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "discovery command unavailable".to_owned())?;
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout
            .take(LIMIT + 1)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        match child
            .try_wait()
            .map_err(|_| "discovery command failed".to_owned())?
        {
            Some(status) => break Some(status),
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let bytes = reader
        .join()
        .map_err(|_| "discovery command failed".to_owned())?
        .map_err(|_| "discovery command failed".to_owned())?;
    if status.is_none() {
        return Err("discovery command timed out".into());
    }
    if !status.is_some_and(|s| s.success()) {
        return Err("discovery command failed".into());
    }
    if bytes.len() as u64 > LIMIT {
        return Err("discovery output exceeds size limit".into());
    }
    serde_json::from_slice(&bytes).map_err(|_| "discovery output malformed".into())
}

/// Read an atomically published pre-rendered snapshot. Group/world-writable files and
/// symlinks are rejected so a weaker sidecar cannot silently change controller input.
pub fn read_snapshot_file(path: &std::path::Path) -> Result<serde_json::Value, &'static str> {
    use std::{
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    if !path.is_absolute() {
        return Err("snapshot path must be absolute");
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| "snapshot unavailable")?;
    let meta = file.metadata().map_err(|_| "snapshot unavailable")?;
    if !meta.is_file() || meta.mode() & 0o022 != 0 || meta.len() > 8 * 1024 * 1024 {
        return Err("snapshot permissions or size invalid");
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(8 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "snapshot unavailable")?;
    if bytes.len() > 8 * 1024 * 1024 {
        return Err("snapshot too large");
    }
    serde_json::from_slice(&bytes).map_err(|_| "snapshot malformed")
}
