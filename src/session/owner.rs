//! The single owner of live connector sessions.

use super::store::SessionIssue;
use crate::identity::{Clock, EnrollmentId, PublicKey};
use crate::policy::{PolicyError, WorkKind};
use crate::quic::{CancelToken, CancelTrigger, CurrentGeneration, cancel_pair};
use crate::store::Store;
use crate::stream::ReliableSession;
use crate::transport::{CloseReason, Generation, SessionId};
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::time::{Instant, timeout_at};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

type Slots = Mutex<HashMap<EnrollmentId, Slot>>;

/// One enrollment's live generation and, while one exists, its session.
struct Slot {
    current: CurrentGeneration,
    active: Option<Active>,
}

struct Active {
    generation: Generation,
    trigger: CancelTrigger,
    /// Resolves (with an error) once the session's handle is dropped.
    released: oneshot::Receiver<()>,
}

/// One active connector per enrollment, ordered by durable generations.
///
/// Issuance runs the store transaction and installs the session while holding the
/// store lock, and revocation work is read under the same lock, so a revocation is
/// either seen by the issuance transaction or finds the issued session to cancel. The
/// in-memory map starts empty: after a restart every enrollment is offline.
pub struct SessionOwner {
    store: Arc<Mutex<Store>>,
    slots: Arc<Slots>,
    cleanup_timeout: Duration,
    blocked: AtomicU64,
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
            slots: Arc::new(Mutex::new(HashMap::new())),
            cleanup_timeout,
            blocked: AtomicU64::new(0),
            clock,
        }
    }

    /// Install a new session for an authenticated `device`. Runs the final
    /// active-device check and takes the next generation in one transaction, makes it
    /// the enrollment's current generation (the previous session's watcher closes it
    /// with `Superseded`), cancels the previous session and waits, bounded, for its
    /// owner to release it.
    pub(crate) async fn issue(
        &self,
        enrollment: EnrollmentId,
        device: PublicKey,
        session: SessionId,
    ) -> Result<Issued, PolicyError> {
        let (issued, previous) = {
            let mut store = lock(&self.store);
            let issue = store.issue_session(&enrollment, &device, self.clock.now())?;
            let (trigger, token) = cancel_pair();
            let (release_tx, released) = oneshot::channel();
            let mut slots = lock(&self.slots);
            let slot = slots.entry(enrollment).or_insert_with(|| Slot {
                current: CurrentGeneration::new(issue.generation),
                active: None,
            });
            slot.current.advance(issue.generation);
            let previous = slot.active.replace(Active {
                generation: issue.generation,
                trigger,
                released,
            });
            let handle = SessionHandle {
                enrollment,
                device,
                session,
                generation: issue.generation,
                token: token.clone(),
                current: slot.current.clone(),
                _release: Release {
                    slots: Arc::downgrade(&self.slots),
                    enrollment,
                    generation: issue.generation,
                    _released: release_tx,
                },
            };
            let issued = Issued {
                issue,
                current: slot.current.clone(),
                token,
                handle,
            };
            (issued, previous)
        };
        if let Some(previous) = previous {
            previous.trigger.cancel(CloseReason::Superseded);
            self.await_release(previous.released, Instant::now() + self.cleanup_timeout)
                .await;
        }
        Ok(issued)
    }

    async fn await_release(&self, released: oneshot::Receiver<()>, deadline: Instant) {
        if timeout_at(deadline, released).await.is_err() {
            self.blocked.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Drain `WorkKind::Disconnect` work: cancel each revoked enrollment's session with
    /// `Revoked`, wait (bounded) for its release, retire its generation so nothing
    /// issued for it can bind, then acknowledge the work. Cleanup work is left for A06.
    /// Returns the number of acknowledged items.
    pub async fn process_disconnects(&self) -> Result<usize, PolicyError> {
        let mut ended = Vec::new();
        let mut done = Vec::new();
        {
            let store = lock(&self.store);
            let work = store.policy_work()?;
            let mut slots = lock(&self.slots);
            for item in work {
                if item.kind != WorkKind::Disconnect {
                    continue;
                }
                if let Some(slot) = slots.remove(&item.enrollment) {
                    if let Some(active) = &slot.active {
                        active.trigger.cancel(CloseReason::Revoked);
                    }
                    ended.push(slot);
                }
                done.push(item.seq);
            }
        }
        let deadline = Instant::now() + self.cleanup_timeout;
        for slot in ended {
            if let Some(active) = slot.active {
                self.await_release(active.released, deadline).await;
            }
            slot.current.retire();
        }
        let mut store = lock(&self.store);
        for seq in &done {
            store.complete_policy_work(*seq)?;
        }
        Ok(done.len())
    }

    /// Cancel every session with `reason` and wait, sharing one bounded deadline, for
    /// their release. Returns how many were still held when it passed.
    pub async fn shutdown(&self, reason: CloseReason) -> u64 {
        let ended: Vec<Slot> = lock(&self.slots).drain().map(|(_, slot)| slot).collect();
        let before = self.blocked_cleanups();
        let deadline = Instant::now() + self.cleanup_timeout;
        for slot in &ended {
            if let Some(active) = &slot.active {
                active.trigger.cancel(reason);
            }
        }
        for slot in ended {
            if let Some(active) = slot.active {
                self.await_release(active.released, deadline).await;
            }
        }
        self.blocked_cleanups() - before
    }

    /// The enrollment's live generation, if a session is installed.
    pub fn active_generation(&self, enrollment: &EnrollmentId) -> Option<Generation> {
        lock(&self.slots)
            .get(enrollment)
            .and_then(|slot| slot.active.as_ref().map(|a| a.generation))
    }

    /// Installed sessions.
    pub fn active_sessions(&self) -> usize {
        lock(&self.slots)
            .values()
            .filter(|slot| slot.active.is_some())
            .count()
    }

    /// Replaced, revoked or shut down sessions whose owner did not release them within
    /// the cleanup bound.
    pub fn blocked_cleanups(&self) -> u64 {
        self.blocked.load(Ordering::Acquire)
    }
}

impl fmt::Debug for SessionOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionOwner")
            .field("active", &self.active_sessions())
            .field("blocked_cleanups", &self.blocked_cleanups())
            .finish_non_exhaustive()
    }
}

/// Removes its session from the owner when dropped, but only while that session is
/// still the enrollment's installed one: a late release of a replaced session never
/// removes its successor.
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
        let mut slots = lock(&slots);
        let installed = slots.get(&self.enrollment).is_some_and(|slot| {
            slot.active
                .as_ref()
                .is_some_and(|active| active.generation == self.generation)
        });
        if installed {
            slots.remove(&self.enrollment);
        }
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
    _release: Release,
}

impl SessionHandle {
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

    /// Still the enrollment's generation and not cancelled. Check before every effect.
    pub fn is_current(&self) -> bool {
        !self.token.is_cancelled() && self.current.is_current(self.generation)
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
