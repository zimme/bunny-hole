//! The single owner of live connector sessions.

use super::store::SessionIssue;
use crate::identity::{Clock, EnrollmentId, PublicKey};
use crate::policy::{PolicyError, WorkKind};
use crate::quic::{CancelToken, CancelTrigger, CurrentGeneration, cancel_pair};
use crate::store::{Store, StoreError};
use crate::stream::ReliableSession;
use crate::transport::{CloseReason, Generation, SessionId};
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tokio::time::{Instant, timeout_at};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

type Slots = Mutex<State>;

#[derive(Default)]
struct State {
    /// Set by [`SessionOwner::shutdown`]; no session is issued or activated after it.
    closed: bool,
    slots: HashMap<EnrollmentId, Slot>,
}

/// One enrollment's live generation, its session and the issued sessions that have
/// not bound yet.
struct Slot {
    current: CurrentGeneration,
    active: Option<Active>,
    /// Issued but unbound. They do not disturb `active` until one activates, so a
    /// handshake that fails after issuance leaves the live session in place.
    pending: HashMap<Generation, Active>,
}

impl Slot {
    fn is_idle(&self) -> bool {
        self.active.is_none() && self.pending.is_empty()
    }

    /// Cancel the active and every pending session with `reason`.
    fn cancel_all(self, reason: CloseReason, released: &mut Vec<oneshot::Receiver<()>>) {
        for entry in self.active.into_iter().chain(self.pending.into_values()) {
            entry.trigger.cancel(reason);
            released.push(entry.released);
        }
    }
}

struct Active {
    trigger: CancelTrigger,
    /// Resolves (with an error) once the session's handle is dropped.
    released: oneshot::Receiver<()>,
    generation: Generation,
}

/// Why [`SessionOwner::issue`] issued nothing.
#[derive(Debug)]
pub(crate) enum IssueError {
    Policy(PolicyError),
    /// The owner was shut down.
    Closed,
}

/// One active connector per enrollment, ordered by durable generations.
///
/// Issuance runs the store transaction and registers the session as pending while
/// holding the store lock, and revocation work is read under the same lock, so a
/// revocation is either seen by the issuance transaction or finds the pending session
/// to cancel. A pending session replaces the live one only when its transport binds
/// ([`SessionHandle::activate`]); a handshake that fails or stalls after issuance
/// leaves the live session untouched. The in-memory map starts empty: after a restart
/// every enrollment is offline. After [`SessionOwner::shutdown`] nothing is issued or
/// activated.
pub struct SessionOwner {
    store: Arc<Mutex<Store>>,
    /// Bounds synchronous SQLite work to one blocking job for this store.
    pub(super) store_worker: Arc<tokio::sync::Semaphore>,
    /// Serializes complete disconnect drains through their cleanup and acknowledgement.
    disconnect_drain: AsyncMutex<()>,
    slots: Arc<Slots>,
    cleanup_timeout: Duration,
    blocked: Arc<AtomicU64>,
    clock: Box<dyn Clock + Send + Sync>,
}

/// What [`SessionOwner::issue`] hands the handshake.
pub(crate) struct Issued {
    pub(crate) issue: SessionIssue,
    pub(crate) current: CurrentGeneration,
    pub(crate) token: CancelToken,
    pub(crate) handle: SessionHandle,
}

impl SessionOwner {
    /// `cleanup_timeout` bounds the wait for a replaced or revoked session's owner to
    /// release it. `clock` (Unix seconds) decides whether a pending enrollment's
    /// approval window has passed.
    pub fn new(
        store: Arc<Mutex<Store>>,
        cleanup_timeout: Duration,
        clock: Box<dyn Clock + Send + Sync>,
    ) -> Self {
        Self {
            store,
            store_worker: Arc::new(tokio::sync::Semaphore::new(1)),
            disconnect_drain: AsyncMutex::new(()),
            slots: Arc::new(Mutex::new(State::default())),
            cleanup_timeout,
            blocked: Arc::new(AtomicU64::new(0)),
            clock,
        }
    }

    /// Issue a pending session for an authenticated `device`: runs the final
    /// active-device check and takes the next generation in one transaction, and
    /// registers the session without touching the live one. Refused once the owner is
    /// shut down, checked under the same locks.
    pub(crate) fn issue(
        &self,
        enrollment: EnrollmentId,
        device: PublicKey,
        session: SessionId,
    ) -> Result<Issued, IssueError> {
        let mut store = lock(&self.store);
        if lock(&self.slots).closed {
            return Err(IssueError::Closed);
        }
        // Keep the store locked through registration to serialize revocation, but
        // never block shutdown or other sessions on a SQLite transaction. Shutdown
        // may consume a generation without installing it. Generations are never reused.
        let issue = store
            .issue_session(&enrollment, &device, self.clock.now())
            .map_err(IssueError::Policy)?;
        let mut state = lock(&self.slots);
        if state.closed {
            return Err(IssueError::Closed);
        }
        let (trigger, token) = cancel_pair();
        let (release_tx, released) = oneshot::channel();
        let slot = state.slots.entry(enrollment).or_insert_with(|| Slot {
            current: CurrentGeneration::new(issue.generation),
            active: None,
            pending: HashMap::new(),
        });
        slot.pending.insert(
            issue.generation,
            Active {
                trigger,
                released,
                generation: issue.generation,
            },
        );
        let handle = SessionHandle {
            enrollment,
            device,
            session,
            generation: issue.generation,
            token: token.clone(),
            current: slot.current.clone(),
            activated: AtomicBool::new(false),
            cleanup_timeout: self.cleanup_timeout,
            blocked: Arc::clone(&self.blocked),
            _release: Release {
                slots: Arc::downgrade(&self.slots),
                enrollment,
                generation: issue.generation,
                _released: release_tx,
            },
        };
        Ok(Issued {
            issue,
            current: slot.current.clone(),
            token,
            handle,
        })
    }

    /// Wait, until `deadline`, for a released session. Returns whether it timed out.
    async fn await_release(&self, released: oneshot::Receiver<()>, deadline: Instant) -> bool {
        await_release(&self.blocked, released, deadline).await
    }

    /// Drain `WorkKind::Disconnect` work: cancel each revoked enrollment's live and
    /// pending sessions with `Revoked`, wait (bounded) for their release, retire its
    /// generation so nothing issued for it can bind, then acknowledge the work. Cleanup
    /// work is left for A06. Returns the number of acknowledged items.
    pub async fn process_disconnects(&self) -> Result<usize, PolicyError> {
        // Keep duplicate drains from acknowledging the same item before the first
        // caller has completed session release and retirement.
        let _drain = self.disconnect_drain.lock().await;
        // SQLite is synchronous. Keep its one blocking worker permit through the
        // in-memory handoff, even if this caller is dropped while the query is running.
        let permit = Arc::clone(&self.store_worker)
            .acquire_owned()
            .await
            .map_err(|_| PolicyError::Store(StoreError::Database))?;
        let store = Arc::clone(&self.store);
        let (work, permit) = tokio::task::spawn_blocking(move || {
            let store = lock(&store);
            let work = store.policy_work()?;
            Ok::<_, PolicyError>((work, permit))
        })
        .await
        .map_err(|_| PolicyError::Store(StoreError::Database))??;
        let mut ended = Vec::new();
        let mut released = Vec::new();
        let mut done = Vec::new();
        {
            // Session issuance uses the same permit, so no generation can be issued
            // between reading durable work and cancelling its pending/live sessions.
            let mut state = lock(&self.slots);
            for item in work {
                if item.kind != WorkKind::Disconnect {
                    continue;
                }
                if let Some(slot) = state.slots.remove(&item.enrollment) {
                    ended.push(slot.current.clone());
                    slot.cancel_all(CloseReason::Revoked, &mut released);
                }
                done.push(item.seq);
            }
        }
        // From here cleanup waits are asynchronous; do not hold up new store work.
        drop(permit);
        for current in ended {
            current.retire();
        }
        if done.is_empty() {
            return Ok(0);
        }
        let deadline = Instant::now() + self.cleanup_timeout;
        for released in released {
            self.await_release(released, deadline).await;
        }
        // Acknowledge only after sessions have been cancelled and retired. The permit
        // again belongs to the blocking job so cancellation cannot free a worker while
        // SQLite is still running.
        let permit = Arc::clone(&self.store_worker)
            .acquire_owned()
            .await
            .map_err(|_| PolicyError::Store(StoreError::Database))?;
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut store = lock(&store);
            for seq in &done {
                store.complete_policy_work(*seq)?;
            }
            Ok::<_, PolicyError>(done.len())
        })
        .await
        .map_err(|_| PolicyError::Store(StoreError::Database))?
    }

    /// Stop issuing and activating, cancel every live and pending session with
    /// `reason` and wait, sharing one bounded deadline, for their release. Returns how
    /// many of this call's sessions were still held when it passed.
    pub async fn shutdown(&self, reason: CloseReason) -> u64 {
        let mut released = Vec::new();
        {
            let mut state = lock(&self.slots);
            state.closed = true;
            for (_, slot) in state.slots.drain() {
                slot.cancel_all(reason, &mut released);
            }
        }
        let deadline = Instant::now() + self.cleanup_timeout;
        let mut blocked = 0;
        for released in released {
            if self.await_release(released, deadline).await {
                blocked += 1;
            }
        }
        blocked
    }

    /// The enrollment's live generation, if a session is installed.
    pub fn active_generation(&self, enrollment: &EnrollmentId) -> Option<Generation> {
        lock(&self.slots)
            .slots
            .get(enrollment)
            .and_then(|slot| slot.active.as_ref().map(|a| a.generation))
    }

    /// Installed (bound) sessions.
    pub fn active_sessions(&self) -> usize {
        lock(&self.slots)
            .slots
            .values()
            .filter(|slot| slot.active.is_some())
            .count()
    }

    /// Issued sessions that have not bound yet.
    pub fn pending_sessions(&self) -> usize {
        lock(&self.slots)
            .slots
            .values()
            .map(|slot| slot.pending.len())
            .sum()
    }

    /// Replaced, revoked or shut down sessions whose owner did not release them within
    /// the cleanup bound.
    pub fn blocked_cleanups(&self) -> u64 {
        self.blocked.load(Ordering::Acquire)
    }
}

async fn await_release(
    blocked: &AtomicU64,
    released: oneshot::Receiver<()>,
    deadline: Instant,
) -> bool {
    let timed_out = timeout_at(deadline, released).await.is_err();
    if timed_out {
        blocked.fetch_add(1, Ordering::AcqRel);
    }
    timed_out
}

impl fmt::Debug for SessionOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionOwner")
            .field("active", &self.active_sessions())
            .field("blocked_cleanups", &self.blocked_cleanups())
            .finish_non_exhaustive()
    }
}

/// Removes its session from the owner when dropped: from the pending set if it never
/// activated (the live session stays), or as the live session only while it is still
/// the installed one, so a late release of a replaced session never removes its
/// successor.
struct Release {
    slots: Weak<Slots>,
    enrollment: EnrollmentId,
    generation: Generation,
    /// Dropped after the removal, which wakes a waiting owner.
    _released: oneshot::Sender<()>,
}

impl Drop for Release {
    fn drop(&mut self) {
        let Some(slots) = self.slots.upgrade() else {
            return;
        };
        let mut state = lock(&slots);
        let Some(slot) = state.slots.get_mut(&self.enrollment) else {
            return;
        };
        let removed = slot.pending.remove(&self.generation);
        let installed = slot
            .active
            .as_ref()
            .is_some_and(|active| active.generation == self.generation);
        let removed_active = installed.then(|| slot.active.take());
        if slot.is_idle() {
            state.slots.remove(&self.enrollment);
        }
        drop(state);
        drop((removed, removed_active));
    }
}

/// The session a successful [`SessionHandle::activate`] replaced, already cancelled
/// with `Superseded`. [`Predecessor::settle`] waits, bounded, for its release.
#[must_use]
pub(crate) struct Predecessor {
    released: oneshot::Receiver<()>,
    deadline: Instant,
    blocked: Arc<AtomicU64>,
}

impl Predecessor {
    /// Returns whether the predecessor was still held when the cleanup bound passed.
    pub(crate) async fn settle(self) -> bool {
        await_release(&self.blocked, self.released, self.deadline).await
    }
}

/// What a runtime worker holds for one session: its identity, its own cancellation and
/// its generation. Dropping it tells the owner the session's work is gone.
pub struct SessionHandle {
    enrollment: EnrollmentId,
    device: PublicKey,
    session: SessionId,
    generation: Generation,
    token: CancelToken,
    current: CurrentGeneration,
    activated: AtomicBool,
    cleanup_timeout: Duration,
    blocked: Arc<AtomicU64>,
    _release: Release,
}

impl SessionHandle {
    /// Make this issued session the enrollment's live one. The transport calls it as
    /// the last step of its own bind, after every other check passed and before the
    /// session carries data: it advances the current generation (the previous
    /// session's watcher closes it with `Superseded`), cancels the previous session
    /// and returns it to [`Predecessor::settle`]. Older pending sessions are cancelled.
    ///
    /// Refused with the session's cancel reason (or `Superseded`, or `Unavailable`
    /// after shutdown) when it was revoked, shut down or replaced by a newer
    /// activation meanwhile. Activating twice is refused.
    pub(crate) fn activate(&self) -> Result<Option<Predecessor>, CloseReason> {
        let refused = || self.token.reason().unwrap_or(CloseReason::Superseded);
        let Some(slots) = self._release.slots.upgrade() else {
            return Err(refused());
        };
        let mut state = lock(&slots);
        if state.closed {
            return Err(self.token.reason().unwrap_or(CloseReason::Unavailable));
        }
        if let Some(reason) = self.token.reason() {
            return Err(reason);
        }
        let Some(slot) = state.slots.get_mut(&self.enrollment) else {
            return Err(refused());
        };
        let Some(entry) = slot.pending.remove(&self.generation) else {
            return Err(refused());
        };
        if slot
            .active
            .as_ref()
            .is_some_and(|active| active.generation > self.generation)
        {
            entry.trigger.cancel(CloseReason::Superseded);
            return Err(CloseReason::Superseded);
        }
        slot.current.advance(self.generation);
        if !slot.current.is_current(self.generation) {
            entry.trigger.cancel(CloseReason::Superseded);
            return Err(CloseReason::Superseded);
        }
        let previous = slot.active.replace(entry);
        let older: Vec<Generation> = slot
            .pending
            .keys()
            .copied()
            .filter(|g| *g < self.generation)
            .collect();
        for generation in older {
            if let Some(stale) = slot.pending.remove(&generation) {
                stale.trigger.cancel(CloseReason::Superseded);
            }
        }
        self.activated.store(true, Ordering::Release);
        drop(state);
        Ok(previous.map(|previous| {
            previous.trigger.cancel(CloseReason::Superseded);
            Predecessor {
                released: previous.released,
                deadline: Instant::now() + self.cleanup_timeout,
                blocked: Arc::clone(&self.blocked),
            }
        }))
    }

    pub fn enrollment(&self) -> &EnrollmentId {
        &self.enrollment
    }

    /// The key the handshake authenticated; pass it to the A04 device requests.
    pub fn device(&self) -> &PublicKey {
        &self.device
    }

    pub fn session(&self) -> SessionId {
        self.session
    }

    pub fn generation(&self) -> Generation {
        self.generation
    }

    /// Activated, still the enrollment's generation and not cancelled. Check before
    /// every effect.
    pub fn is_current(&self) -> bool {
        self.activated.load(Ordering::Acquire)
            && !self.token.is_cancelled()
            && self.current.is_current(self.generation)
    }

    /// Fence in-flight store work before retiring this session's effects.
    pub(crate) fn finish(&self) {
        self.activated.store(false, Ordering::Release);
    }

    /// This session's cancellation, for its child tasks.
    pub fn token(&self) -> CancelToken {
        self.token.clone()
    }
}

impl fmt::Debug for SessionHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionHandle")
            .field("enrollment", &self.enrollment)
            .field("session", &self.session)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

/// Minimal session actor for A05: wait until the session ends (peer close, idle
/// timeout, supersession or cancellation), close it to release its streams within the
/// transport's bound, then release the handle. Returns the reason it ended.
pub async fn serve_until_closed<S: ReliableSession>(
    session: &S,
    handle: SessionHandle,
) -> CloseReason {
    let reason = session.closed().await;
    let _ = session.close(reason).await;
    drop(handle);
    reason
}
