//! One WSS connection: the pending (pre-admission) phase, the bound session and the
//! driver task that owns the Yamux connection.

use super::io::{Ctl, InnerTlsIo, PeerClose, TokioToFutures};
use super::stream::{Permits, WssStream};
use super::{Plan, WssError, close_code, reason_from_close_code};
use crate::quic::{
    AbortOnDrop, AdmittedSession, CancelToken, ChannelBinding, CurrentGeneration, StreamBudget,
};
use crate::stream::{ReliableSession, StreamError};
use crate::transport::{CloseReason, Generation, Limits, SessionContext, SessionId, Transport};
use sha2::{Digest, Sha256};
use std::future::poll_fn;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex as AsyncMutex, Notify, OwnedSemaphorePermit, mpsc, oneshot, watch};
use tokio::time::timeout;
use zeroize::Zeroizing;

const BINDING_LABEL: &[u8] = b"carrothole-wss-binding-v1";
pub(super) const EXPORTER_LABEL: &[u8] = b"EXPORTER-carrothole-wss-binding-v1";

/// Longest the closing side waits for the peer to finish the WebSocket close.
const CLOSE_LINGER: Duration = Duration::from_millis(500);

// ---------------------------------------------------------------------------------
// Shared link state

/// State shared by the driver, the pending connection, the session and its streams.
pub(super) struct Link {
    /// A local close request; the first reason wins.
    stop: watch::Sender<Option<CloseReason>>,
    /// The reason the session ended, set once by the driver before it fails streams.
    ended: watch::Sender<Option<CloseReason>>,
    /// The driver task has fully finished.
    finished: watch::Sender<bool>,
    operation_timeout: Duration,
    chunk_max: usize,
}

impl Link {
    pub(super) fn new(limits: &Limits) -> Arc<Self> {
        let chunk_max = usize::try_from(limits.max_stream_frame_bytes())
            .unwrap_or(usize::MAX)
            .clamp(1, super::stream::MAX_CHUNK);
        Arc::new(Self {
            stop: watch::channel(None).0,
            ended: watch::channel(None).0,
            finished: watch::channel(false).0,
            operation_timeout: limits.operation_timeout(),
            chunk_max,
        })
    }

    pub(super) fn close_local(&self, reason: CloseReason) {
        self.stop.send_if_modified(|current| {
            if current.is_none() {
                *current = Some(reason);
                true
            } else {
                false
            }
        });
    }

    pub(super) fn ended(&self) -> Option<CloseReason> {
        *self.ended.borrow()
    }

    pub(super) fn operation_timeout(&self) -> Duration {
        self.operation_timeout
    }

    pub(super) fn chunk_max(&self) -> usize {
        self.chunk_max
    }

    pub(super) fn set_ended(&self, reason: CloseReason) {
        self.ended.send_if_modified(|current| {
            if current.is_none() {
                *current = Some(reason);
                true
            } else {
                false
            }
        });
    }

    async fn wait_ended(&self) -> CloseReason {
        let mut rx = self.ended.subscribe();
        match rx.wait_for(|reason| reason.is_some()).await {
            Ok(reason) => reason.unwrap_or(CloseReason::Cancelled),
            Err(_) => CloseReason::Cancelled,
        }
    }

    async fn wait_finished(&self) {
        let mut rx = self.finished.subscribe();
        let _ = rx.wait_for(|done| *done).await;
    }
}

/// The links of one listener, and whether the listener has been closed. The flag and the
/// list share one lock so no link can be registered after the closing sweep.
pub(super) struct Links {
    closed: bool,
    links: Vec<Weak<Link>>,
}

pub(super) type Registry = Arc<Mutex<Links>>;

pub(super) fn new_registry() -> Registry {
    Arc::new(Mutex::new(Links {
        closed: false,
        links: Vec::new(),
    }))
}

pub(super) fn registry_closed(registry: &Registry) -> bool {
    registry
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .closed
}

// ---------------------------------------------------------------------------------
// Pre-bind gate

struct Bound {
    accept_tx: mpsc::Sender<WssStream>,
    session: Arc<StreamBudget>,
    host: Arc<StreamBudget>,
}

enum GateState {
    /// Before bind: at most one peer stream, the control stream, is kept.
    Pending {
        seen: bool,
        control: Option<yamux::Stream>,
    },
    Bound(Bound),
}

/// Decides, per peer-opened stream, whether it is the control stream, a data stream or
/// refused. Owned jointly by the driver and the connection handle.
struct Gate {
    state: Mutex<GateState>,
    control_ready: Notify,
    rejected: AtomicU64,
}

impl Gate {
    fn lock(&self) -> MutexGuard<'_, GateState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

type OpenReply = oneshot::Sender<Result<yamux::Stream, StreamError>>;

// ---------------------------------------------------------------------------------
// Driver

enum Event {
    Inbound(Option<yamux::Result<yamux::Stream>>),
    Opened(yamux::Result<yamux::Stream>),
}

struct Driver {
    mux: yamux::Connection<TokioToFutures<InnerTlsIo>>,
    pending_open: Option<OpenReply>,
    gate: Arc<Gate>,
    link: Arc<Link>,
}

impl Driver {
    fn poll_event(&mut self, cx: &mut Context<'_>) -> Poll<Event> {
        if self.pending_open.is_some()
            && let Poll::Ready(opened) = self.mux.poll_new_outbound(cx)
        {
            return Poll::Ready(Event::Opened(opened));
        }
        self.mux.poll_next_inbound(cx).map(Event::Inbound)
    }

    /// Refuse a peer stream: reset it with `reason` and count it. It never surfaces.
    fn refuse(&self, stream: yamux::Stream, reason: CloseReason) {
        let mut refused = WssStream::new(stream, Arc::clone(&self.link), Permits::none());
        crate::stream::ReliableStream::reset(&mut refused, reason);
        self.gate.rejected.fetch_add(1, Ordering::AcqRel);
    }

    fn on_inbound(&self, stream: yamux::Stream) {
        let mut state = self.gate.lock();
        match &mut *state {
            GateState::Pending { seen, control } => {
                if *seen {
                    drop(state);
                    self.refuse(stream, CloseReason::ProtocolError);
                } else {
                    *seen = true;
                    *control = Some(stream);
                    drop(state);
                    self.gate.control_ready.notify_one();
                }
            }
            GateState::Bound(bound) => {
                let permits = bound
                    .session
                    .try_acquire()
                    .and_then(|session| Some((session, bound.host.try_acquire()?)));
                let Some((session, host)) = permits else {
                    drop(state);
                    self.refuse(stream, CloseReason::LimitExceeded);
                    return;
                };
                let wrapped = WssStream::new(
                    stream,
                    Arc::clone(&self.link),
                    Permits {
                        _session: Some(session),
                        _host: Some(host),
                    },
                );
                // The queue holds at most one stream per session permit, so a full queue
                // means the session is being torn down; the stream is dropped (reset).
                let _ = bound.accept_tx.try_send(wrapped);
            }
        }
    }

    fn fail_pending_open(&mut self, reason: CloseReason) {
        if let Some(reply) = self.pending_open.take() {
            let _ = reply.send(Err(StreamError::SessionClosed(reason)));
        }
    }
}

/// Why a connection the peer or the network ended ended.
fn peer_reason(ctl: &Ctl, error: Option<&yamux::ConnectionError>) -> CloseReason {
    if ctl.violated() {
        return CloseReason::ProtocolError;
    }
    match ctl.peer_close() {
        PeerClose::Code(code) => return reason_from_close_code(code),
        PeerClose::NoCode => return CloseReason::Unavailable,
        PeerClose::None => {}
    }
    match error {
        // Yamux also wraps underlying transport failures in Decode. Preserve
        // terminal framing errors and explicit close codes above.
        Some(yamux::ConnectionError::Decode(yamux::FrameDecodeError::Io(e)))
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::TimedOut
            ) =>
        {
            CloseReason::Unavailable
        }
        Some(
            yamux::ConnectionError::Decode(_)
            | yamux::ConnectionError::InvalidWindowUpdate
            | yamux::ConnectionError::TooManyStreams
            | yamux::ConnectionError::NoMoreStreamIds,
        ) => CloseReason::ProtocolError,
        _ => CloseReason::Unavailable,
    }
}

async fn drive(
    mut driver: Driver,
    ctl: Arc<Ctl>,
    mut commands: mpsc::Receiver<OpenReply>,
    idle: Duration,
) {
    let mut stop = driver.link.stop.subscribe();
    let every = (idle / 3).max(Duration::from_millis(5));
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // `graceful`: this side decided to end it and the socket may still work.
    let (reason, graceful) = loop {
        tokio::select! {
            biased;
            changed = stop.wait_for(|reason| reason.is_some()) => {
                let reason = changed.ok().and_then(|r| *r).unwrap_or(CloseReason::Cancelled);
                break (reason, true);
            }
            command = commands.recv(), if driver.pending_open.is_none() => match command {
                Some(reply) => driver.pending_open = Some(reply),
                None => break (CloseReason::Cancelled, true),
            },
            _ = tick.tick() => {
                // Anything received, a pong included, counts as liveness.
                if ctl.idle_for() >= idle {
                    break (CloseReason::Timeout, false);
                }
                ctl.request_ping();
            }
            event = poll_fn(|cx| driver.poll_event(cx)) => match event {
                Event::Inbound(Some(Ok(stream))) => driver.on_inbound(stream),
                Event::Inbound(Some(Err(error))) => break (peer_reason(&ctl, Some(&error)), false),
                Event::Inbound(None) => break (peer_reason(&ctl, None), false),
                Event::Opened(Ok(stream)) => {
                    if let Some(reply) = driver.pending_open.take() {
                        let _ = reply.send(Ok(stream));
                    }
                }
                Event::Opened(Err(yamux::ConnectionError::TooManyStreams)) => {
                    if let Some(reply) = driver.pending_open.take() {
                        let _ = reply.send(Err(StreamError::LimitExceeded));
                    }
                }
                Event::Opened(Err(error)) => break (peer_reason(&ctl, Some(&error)), false),
            },
        }
    };

    // Streams fail with the reason from this point on, before anything is torn down.
    driver.link.set_ended(reason);
    let reason = driver.link.ended().unwrap_or(reason);
    driver.fail_pending_open(reason);
    commands.close();
    if graceful {
        graceful_close(&mut driver, &ctl, reason).await;
    }
    drop(driver);
    drop(commands);
}

/// Send the WebSocket close frame carrying `reason`, then give the peer a moment to
/// finish the close so it reads the code before the socket goes away.
async fn graceful_close(driver: &mut Driver, ctl: &Ctl, reason: CloseReason) {
    ctl.request_close(close_code(reason));
    // Streams are only woken when the connection is dropped, so the whole close is kept
    // short: half a second to flush, half a second to linger.
    let operation = driver.link.operation_timeout;
    // Polling the connection makes the adapter flush the close frame; peer streams that
    // arrive meanwhile are discarded (dropping them resets them).
    let flushed = timeout(
        operation.min(CLOSE_LINGER),
        poll_fn(|cx| {
            loop {
                match driver.mux.poll_next_inbound(cx) {
                    Poll::Ready(Some(Ok(_))) => continue,
                    Poll::Ready(_) => return Poll::Ready(()),
                    Poll::Pending => break,
                }
            }
            if ctl.close_flushed() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }),
    )
    .await
    .is_ok();
    if !flushed {
        return;
    }
    // The peer's end of the close is its echo or the socket closing.
    let _ = timeout(
        operation.min(CLOSE_LINGER),
        poll_fn(|cx| {
            loop {
                match driver.mux.poll_next_inbound(cx) {
                    Poll::Ready(Some(Ok(_))) => continue,
                    Poll::Ready(_) => return Poll::Ready(()),
                    Poll::Pending => return Poll::Pending,
                }
            }
        }),
    )
    .await;
}

fn spawn_driver(
    mux: yamux::Connection<TokioToFutures<InnerTlsIo>>,
    ctl: Arc<Ctl>,
    gate: Arc<Gate>,
    link: Arc<Link>,
    commands: mpsc::Receiver<OpenReply>,
    idle: Duration,
) {
    let driver = Driver {
        mux,
        pending_open: None,
        gate,
        link: Arc::clone(&link),
    };
    tokio::spawn(async move {
        drive(driver, ctl, commands, idle).await;
        link.finished.send_replace(true);
    });
}

// ---------------------------------------------------------------------------------
// Pending connection

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Role {
    Client,
    Server,
}

/// A TLS-authenticated, upgraded WebSocket that is not yet an admitted session.
pub struct PendingConnection {
    link: Arc<Link>,
    gate: Arc<Gate>,
    commands: mpsc::Sender<OpenReply>,
    exporter: Zeroizing<[u8; 32]>,
    role: Role,
    deadline: tokio::time::Instant,
    limits: Limits,
    plan: Plan,
    host_budget: Arc<StreamBudget>,
    control_taken: AtomicBool,
    bound: bool,
    /// Holds one of the listener's `max_pending_handshakes` slots until bind or drop.
    slot: Option<OwnedSemaphorePermit>,
    _watchdog: AbortOnDrop,
}

pub(super) struct PendingParts {
    pub(super) io: InnerTlsIo,
    pub(super) ctl: Arc<Ctl>,
    pub(super) exporter: [u8; 32],
    pub(super) role: Role,
    pub(super) limits: Limits,
    pub(super) plan: Plan,
    pub(super) host_budget: Arc<StreamBudget>,
    pub(super) started: tokio::time::Instant,
    pub(super) slot: Option<OwnedSemaphorePermit>,
    pub(super) registry: Option<Registry>,
}

impl PendingConnection {
    pub(super) fn new(parts: PendingParts) -> Self {
        let PendingParts {
            io,
            ctl,
            exporter,
            role,
            limits,
            plan,
            host_budget,
            started,
            slot,
            registry,
        } = parts;
        let link = Link::new(&limits);
        if let Some(registry) = registry {
            let mut guard = registry.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.closed {
                // The listener closed while this connection was finishing its handshake.
                link.close_local(CloseReason::Unavailable);
            } else {
                guard.links.retain(|weak| weak.strong_count() > 0);
                guard.links.push(Arc::downgrade(&link));
            }
        }
        let gate = Arc::new(Gate {
            state: Mutex::new(GateState::Pending {
                // The client never expects a peer-opened stream before admission.
                seen: role == Role::Client,
                control: None,
            }),
            control_ready: Notify::new(),
            rejected: AtomicU64::new(0),
        });
        let mode = match role {
            Role::Client => yamux::Mode::Client,
            Role::Server => yamux::Mode::Server,
        };
        let mux = yamux::Connection::new(TokioToFutures(io), plan.yamux_config(), mode);
        let (commands, receiver) = mpsc::channel(8);
        spawn_driver(
            mux,
            ctl,
            Arc::clone(&gate),
            Arc::clone(&link),
            receiver,
            limits.idle_timeout(),
        );
        let deadline = started + limits.handshake_timeout();
        let watched = Arc::clone(&link);
        let watchdog = AbortOnDrop(tokio::spawn(async move {
            tokio::time::sleep_until(deadline).await;
            watched.close_local(CloseReason::Timeout);
        }));
        Self {
            link,
            gate,
            commands,
            exporter: Zeroizing::new(exporter),
            role,
            deadline,
            limits,
            plan,
            host_budget,
            control_taken: AtomicBool::new(false),
            bound: false,
            slot,
            _watchdog: watchdog,
        }
    }

    fn binding(&self, session: SessionId) -> ChannelBinding {
        let mut hash = Sha256::new();
        hash.update(BINDING_LABEL);
        hash.update(self.exporter.as_slice());
        hash.update(session.as_bytes());
        ChannelBinding::from_bytes(hash.finalize().into())
    }

    /// The value A05 signs into the admission for `session` on this connection.
    pub fn channel_binding(&self, session: SessionId) -> Result<ChannelBinding, WssError> {
        Ok(self.binding(session))
    }

    /// Close this pending transport with the reason produced by the A05 handshake.
    pub fn refuse(&self, reason: CloseReason) {
        self.link.close_local(reason);
    }

    /// The single pre-admission stream for A05's transcript: the client opens it (it
    /// becomes visible to the server with its first write), the server accepts it. Usable
    /// once; bounded by the handshake deadline and outside the stream budget.
    pub async fn control(&self) -> Result<WssStream, WssError> {
        if self.control_taken.swap(true, Ordering::AcqRel) {
            return Err(WssError::ControlTaken);
        }
        let remaining = self
            .deadline
            .saturating_duration_since(tokio::time::Instant::now());
        let acquire = async {
            match self.role {
                Role::Client => {
                    let (reply, receiver) = oneshot::channel();
                    self.commands
                        .send(reply)
                        .await
                        .map_err(|_| WssError::Closed)?;
                    receiver
                        .await
                        .map_err(|_| WssError::Closed)?
                        .map_err(|_| WssError::Closed)
                }
                Role::Server => loop {
                    let mut notified = std::pin::pin!(self.gate.control_ready.notified());
                    notified.as_mut().enable();
                    if let GateState::Pending { control, .. } = &mut *self.gate.lock()
                        && let Some(stream) = control.take()
                    {
                        break Ok(stream);
                    }
                    if self.link.ended().is_some() {
                        break Err(WssError::Closed);
                    }
                    tokio::select! {
                        () = &mut notified => {}
                        _ = self.link.wait_ended() => {}
                    }
                },
            }
        };
        let stream = timeout(remaining, acquire)
            .await
            .map_err(|_| WssError::HandshakeTimeout)??;
        Ok(WssStream::new(
            stream,
            Arc::clone(&self.link),
            Permits::none(),
        ))
    }

    fn reject(self, reason: CloseReason, error: WssError) -> WssError {
        self.link.close_local(reason);
        error
    }

    /// Verify `admitted` against this connection and make it a session. Any failure
    /// closes the connection; the admission is consumed either way.
    pub fn bind(self, admitted: AdmittedSession) -> Result<WssSession, WssError> {
        self.bind_committed(admitted, || Ok(()))
    }

    /// Bind admission and atomically activate its session owner before opening streams.
    pub fn bind_committed(
        mut self,
        admitted: AdmittedSession,
        commit: impl FnOnce() -> Result<(), CloseReason>,
    ) -> Result<WssSession, WssError> {
        if tokio::time::Instant::now() >= self.deadline {
            return Err(self.reject(CloseReason::Timeout, WssError::HandshakeTimeout));
        }
        if self.link.ended().is_some() {
            return Err(WssError::Closed);
        }
        if Instant::now() >= admitted.expires_at {
            return Err(self.reject(CloseReason::Timeout, WssError::Expired));
        }
        if admitted.negotiated.transport() != Transport::Wss {
            return Err(self.reject(CloseReason::ProtocolError, WssError::TransportMismatch));
        }
        let Some(negotiated_streams) = admitted.negotiated.max_streams() else {
            return Err(self.reject(CloseReason::ProtocolError, WssError::Unbound));
        };
        // Both sides apply the same negotiated cap; one that this side's queue cap cannot
        // carry would let the peer open more streams than Yamux allows here, which ends
        // the connection instead of refusing one stream.
        if negotiated_streams > self.plan.streams {
            return Err(self.reject(CloseReason::ProtocolError, WssError::StreamCap));
        }
        // A replacement is pending until commit advances the generation.
        // Check the resulting generation before opening the stream gate below.
        if self.binding(admitted.session) != admitted.channel_binding {
            return Err(self.reject(CloseReason::ProtocolError, WssError::BindingMismatch));
        }
        let context = match SessionContext::new(
            admitted.session,
            admitted.generation,
            admitted.negotiated,
            self.limits,
            admitted.leases,
        ) {
            Ok(context) => context,
            Err(e) => {
                return Err(self.reject(CloseReason::ProtocolError, WssError::Leases(e)));
            }
        };

        if self.link.ended().is_some() {
            return Err(self.reject(CloseReason::Unavailable, WssError::Closed));
        }
        if let Some(reason) = admitted.cancel.reason() {
            let error = if reason == CloseReason::Superseded {
                WssError::StaleGeneration
            } else {
                WssError::Closed
            };
            return Err(self.reject(reason, error));
        }
        if let Err(reason) = commit() {
            let error = if reason == CloseReason::Superseded {
                WssError::StaleGeneration
            } else {
                WssError::Closed
            };
            return Err(self.reject(reason, error));
        }
        if !admitted.current_generation.is_current(admitted.generation) {
            return Err(self.reject(CloseReason::Superseded, WssError::StaleGeneration));
        }
        if let Some(reason) = admitted.cancel.reason() {
            let error = if reason == CloseReason::Superseded {
                WssError::StaleGeneration
            } else {
                WssError::Closed
            };
            return Err(self.reject(reason, error));
        }

        self.bound = true;
        drop(self.slot.take());
        let cap = negotiated_streams;
        let session_budget = StreamBudget::new(cap);
        let (accept_tx, accept_rx) = mpsc::channel(cap.max(1) as usize + 1);
        // Admission verified: open the gate. An unclaimed control stream is dropped.
        let previous = std::mem::replace(
            &mut *self.gate.lock(),
            GateState::Bound(Bound {
                accept_tx,
                session: Arc::clone(&session_budget),
                host: Arc::clone(&self.host_budget),
            }),
        );
        drop(previous);
        let shared = Arc::new(Shared {
            link: Arc::clone(&self.link),
            gate: Arc::clone(&self.gate),
            commands: self.commands.clone(),
            session_budget,
            host_budget: Arc::clone(&self.host_budget),
            generation: admitted.generation,
            current: admitted.current_generation,
            context: Mutex::new(context),
        });
        let cancel = tokio::spawn(watch_cancel(Arc::clone(&shared), admitted.cancel));
        let supersede = tokio::spawn(watch_generation(Arc::clone(&shared)));
        Ok(WssSession {
            shared,
            accepted: AsyncMutex::new(accept_rx),
            _watchers: (AbortOnDrop(cancel), AbortOnDrop(supersede)),
        })
    }
}

impl Drop for PendingConnection {
    fn drop(&mut self) {
        if !self.bound {
            self.link.close_local(CloseReason::Cancelled);
        }
    }
}

impl std::fmt::Debug for PendingConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingConnection")
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------------
// Session

struct Shared {
    link: Arc<Link>,
    gate: Arc<Gate>,
    commands: mpsc::Sender<OpenReply>,
    session_budget: Arc<StreamBudget>,
    host_budget: Arc<StreamBudget>,
    generation: Generation,
    current: CurrentGeneration,
    context: Mutex<SessionContext>,
}

impl Shared {
    /// The session may start or accept work only while open and current.
    fn live(&self) -> Result<(), StreamError> {
        if let Some(reason) = self.link.ended() {
            return Err(StreamError::SessionClosed(reason));
        }
        if !self.current.is_current(self.generation) {
            self.link.close_local(CloseReason::Superseded);
            return Err(StreamError::SessionClosed(CloseReason::Superseded));
        }
        Ok(())
    }

    fn acquire(&self) -> Result<Permits, StreamError> {
        let session = self
            .session_budget
            .try_acquire()
            .ok_or(StreamError::LimitExceeded)?;
        let host = self
            .host_budget
            .try_acquire()
            .ok_or(StreamError::LimitExceeded)?;
        Ok(Permits {
            _session: Some(session),
            _host: Some(host),
        })
    }
}

async fn watch_cancel(shared: Arc<Shared>, mut token: CancelToken) {
    let reason = token.cancelled().await;
    shared.link.close_local(reason);
}

/// Closes the session as soon as the owner's generation moves past this session's, so
/// no stream outlives its replacement.
async fn watch_generation(shared: Arc<Shared>) {
    let mut changes = shared.current.subscribe();
    loop {
        if !shared.current.is_current(shared.generation) {
            shared.link.close_local(CloseReason::Superseded);
            return;
        }
        if changes.changed().await.is_err() {
            return;
        }
    }
}

/// An admitted WSS session: the owner of its connection, stream registry and shutdown.
pub struct WssSession {
    shared: Arc<Shared>,
    accepted: AsyncMutex<mpsc::Receiver<WssStream>>,
    _watchers: (AbortOnDrop, AbortOnDrop),
}

impl WssSession {
    pub fn generation(&self) -> Generation {
        self.shared.generation
    }

    /// Streams currently open in either direction.
    pub fn open_streams(&self) -> u32 {
        self.shared.session_budget.in_use()
    }

    /// Peer-opened streams refused (before bind or because a cap was full).
    pub fn rejected_streams(&self) -> u64 {
        self.shared.gate.rejected.load(Ordering::Acquire)
    }

    /// The R01 admission state bound to this session, for dispatching decoded frames.
    pub fn context(&self) -> MutexGuard<'_, SessionContext> {
        self.shared
            .context
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    async fn accept_stream(&self) -> Result<WssStream, StreamError> {
        if let Some(reason) = self.shared.link.ended() {
            return Err(StreamError::SessionClosed(reason));
        }
        let mut accepted = self.accepted.lock().await;
        let stream = tokio::select! {
            stream = accepted.recv() => stream,
            reason = self.shared.link.wait_ended() => {
                return Err(StreamError::SessionClosed(reason));
            }
        };
        let Some(stream) = stream else {
            let reason = self.shared.link.wait_ended().await;
            return Err(StreamError::SessionClosed(reason));
        };
        self.shared.live()?; // accept-live
        Ok(stream)
    }

    async fn open_stream(&self) -> Result<WssStream, StreamError> {
        self.shared.live()?;
        let permits = self.shared.acquire()?;
        let link = &self.shared.link;
        let closed = |link: &Link| {
            StreamError::SessionClosed(link.ended().unwrap_or(CloseReason::Cancelled))
        };
        let (reply, receiver) = oneshot::channel();
        timeout(link.operation_timeout, self.shared.commands.send(reply))
            .await
            .map_err(|_| StreamError::Timeout)?
            .map_err(|_| closed(link))?;
        let stream = timeout(link.operation_timeout, receiver)
            .await
            .map_err(|_| StreamError::Timeout)?
            .map_err(|_| closed(link))??;
        Ok(WssStream::new(stream, Arc::clone(link), permits))
    }

    async fn close_session(&self, reason: CloseReason) -> Result<(), StreamError> {
        self.shared.link.close_local(reason);
        timeout(self.shared.link.operation_timeout, async {
            self.shared.session_budget.wait_idle().await;
            self.shared.link.wait_finished().await;
        })
        .await
        .map_err(|_| StreamError::Timeout)
    }
}

impl ReliableSession for WssSession {
    type Stream = WssStream;

    fn open(&self) -> impl Future<Output = Result<WssStream, StreamError>> + Send {
        self.open_stream()
    }

    fn accept(&self) -> impl Future<Output = Result<WssStream, StreamError>> + Send {
        self.accept_stream()
    }

    fn close(&self, reason: CloseReason) -> impl Future<Output = Result<(), StreamError>> + Send {
        self.close_session(reason)
    }

    fn closed(&self) -> impl Future<Output = CloseReason> + Send {
        self.shared.link.wait_ended()
    }
}

impl Drop for WssSession {
    fn drop(&mut self) {
        self.shared.link.close_local(CloseReason::Cancelled);
    }
}

impl std::fmt::Debug for WssSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WssSession")
            .field("generation", &self.shared.generation)
            .field("open_streams", &self.open_streams())
            .finish_non_exhaustive()
    }
}

/// Close every link of a listener with `reason` and wait, bounded, for them to finish.
pub(super) async fn close_all(registry: &Registry, reason: CloseReason, within: Duration) {
    let links: Vec<Arc<Link>> = {
        let mut guard = registry.lock().unwrap_or_else(PoisonError::into_inner);
        guard.closed = true;
        guard.links.iter().filter_map(Weak::upgrade).collect()
    };
    for link in &links {
        link.close_local(reason);
    }
    let _ = timeout(within, async {
        for link in &links {
            link.wait_finished().await;
        }
    })
    .await;
}
