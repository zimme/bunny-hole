//! One QUIC connection: the pending (pre-admission) phase, the bound session and its
//! streams.

use super::endpoint::map_connection_error;
use super::{
    AbortOnDrop, AdmittedSession, CancelToken, ChannelBinding, CurrentGeneration, QuicError,
    QuicOptions, StreamBudget, StreamPermit, reason_code, reason_from_code,
};
use crate::session::PeerPermit;
use crate::stream::{ReliableSession, ReliableStream, StreamError};
use crate::transport::{CloseReason, Generation, Limits, SessionContext, SessionId, Transport};
use quinn::{ConnectionError, ReadError, VarInt, WriteError};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{Sleep, timeout};

const EXPORTER_LABEL: &[u8] = b"EXPORTER-carrothole-quic-binding-v1";

/// Transport parameters derived from validated limits. Windows bound both unread inbound
/// data and unsent queued data; the peer may open at most the per-session cap of
/// bidirectional streams and no unidirectional ones.
pub(super) fn transport_config(
    limits: &Limits,
    options: &QuicOptions,
) -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    let idle = limits.idle_timeout();
    t.max_idle_timeout(quinn::IdleTimeout::try_from(idle).ok());
    t.keep_alive_interval(Some(idle / 3));
    // Before admission exactly one bidirectional stream (the control stream) is allowed
    // and the connection window is no larger than one stream window, so an
    // unauthenticated peer can neither open data streams nor park unread bytes.
    // `PendingConnection::bind` raises both once the admission is verified.
    t.max_concurrent_bidi_streams(VarInt::from_u32(1));
    t.max_concurrent_uni_streams(VarInt::from_u32(0));
    t.stream_receive_window(VarInt::from_u32(limits.max_stream_frame_bytes()));
    t.receive_window(VarInt::from_u32(limits.max_stream_frame_bytes()));
    t.send_window(limits.max_queued_bytes());
    if options.datagrams {
        let size = (limits.max_datagram_bytes() as usize).saturating_mul(64);
        t.datagram_receive_buffer_size(Some(size));
        t.datagram_send_buffer_size(size);
    } else {
        t.datagram_receive_buffer_size(None);
    }
    Arc::new(t)
}

/// State shared by the pending phase, the session and its streams.
pub(super) struct Link {
    conn: quinn::Connection,
    /// Reason this side closed with, as a `reason_code`; zero while open.
    local_reason: AtomicU8,
    operation_timeout: Duration,
    max_write: usize,
    datagrams: std::sync::atomic::AtomicBool,
    max_datagram_bytes: std::sync::atomic::AtomicUsize,
}

impl Link {
    fn new(conn: quinn::Connection, limits: &Limits) -> Arc<Self> {
        Arc::new(Self {
            conn,
            local_reason: AtomicU8::new(0),
            operation_timeout: limits.operation_timeout(),
            max_write: limits.max_stream_frame_bytes() as usize,
            datagrams: std::sync::atomic::AtomicBool::new(false),
            max_datagram_bytes: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    pub(super) fn close_local(&self, reason: CloseReason) {
        let code = reason_code(reason);
        let _ =
            self.local_reason
                .compare_exchange(0, code as u8, Ordering::AcqRel, Ordering::Acquire);
        self.conn.close(VarInt::from_u32(code), b"");
    }

    fn local_reason(&self) -> CloseReason {
        match u64::from(self.local_reason.load(Ordering::Acquire)) {
            0 => CloseReason::Cancelled,
            code => reason_from_code(code),
        }
    }

    fn reason_for(&self, error: &ConnectionError) -> CloseReason {
        match error {
            ConnectionError::ApplicationClosed(c) => reason_from_code(c.error_code.into_inner()),
            ConnectionError::LocallyClosed => self.local_reason(),
            ConnectionError::TimedOut => CloseReason::Timeout,
            _ => CloseReason::Unavailable,
        }
    }

    fn map_io(&self, error: io::Error) -> io::Error {
        let Some(inner) = error.get_ref() else {
            return error;
        };
        let mapped = if let Some(e) = inner.downcast_ref::<ReadError>() {
            match e {
                ReadError::Reset(code) => StreamError::Reset(reason_from_code(code.into_inner())),
                ReadError::ConnectionLost(c) => StreamError::SessionClosed(self.reason_for(c)),
                _ => StreamError::SessionClosed(self.local_reason()),
            }
        } else if let Some(e) = inner.downcast_ref::<WriteError>() {
            match e {
                WriteError::Stopped(code) => {
                    StreamError::Reset(reason_from_code(code.into_inner()))
                }
                WriteError::ConnectionLost(c) => StreamError::SessionClosed(self.reason_for(c)),
                _ => StreamError::SessionClosed(self.local_reason()),
            }
        } else {
            return error;
        };
        mapped.into_io()
    }

    fn export_binding(&self, session: SessionId) -> Result<ChannelBinding, QuicError> {
        let mut out = [0u8; 32];
        self.conn
            .export_keying_material(&mut out, EXPORTER_LABEL, session.as_bytes())
            .map_err(|_| QuicError::Handshake)?;
        Ok(ChannelBinding(out))
    }
}

// ---------------------------------------------------------------------------------
// Streams

pub(super) struct Permits {
    _session: Option<StreamPermit>,
    _host: Option<StreamPermit>,
}

/// One QUIC bidirectional stream. See [`crate::stream`] for its semantics.
pub struct QuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    link: Arc<Link>,
    _permits: Permits,
    finished: bool,
    write_timer: Option<Pin<Box<Sleep>>>,
}

impl QuicStream {
    fn new(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        link: Arc<Link>,
        permits: Permits,
    ) -> Self {
        Self {
            send,
            recv,
            link,
            _permits: permits,
            finished: false,
            write_timer: None,
        }
    }

    fn abort(&mut self, reason: CloseReason) {
        let code = VarInt::from_u32(reason_code(reason));
        let _ = self.send.reset(code);
        let _ = self.recv.stop(code);
        self.finished = true;
    }
}

impl std::fmt::Debug for QuicStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("QuicStream(..)")
    }
}

impl Drop for QuicStream {
    fn drop(&mut self) {
        if !self.finished {
            self.abort(CloseReason::Cancelled);
        } else {
            let _ = self
                .recv
                .stop(VarInt::from_u32(reason_code(CloseReason::Cancelled)));
        }
    }
}

impl AsyncRead for QuicStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        AsyncRead::poll_read(Pin::new(&mut this.recv), cx, buf).map_err(|e| this.link.map_io(e))
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let len = buf.len().min(this.link.max_write);
        match AsyncWrite::poll_write(Pin::new(&mut this.send), cx, &buf[..len]) {
            Poll::Ready(result) => {
                this.write_timer = None;
                Poll::Ready(result.map_err(|e| this.link.map_io(e)))
            }
            Poll::Pending => {
                let op = this.link.operation_timeout;
                let timer = this
                    .write_timer
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(op)));
                if timer.as_mut().poll(cx).is_ready() {
                    this.write_timer = None;
                    return Poll::Ready(Err(StreamError::Timeout.into_io()));
                }
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Half close: finish only the sending direction.
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.finished = true;
        match this.send.finish() {
            Ok(()) | Err(quinn::ClosedStream { .. }) => Poll::Ready(Ok(())),
        }
    }
}

impl ReliableStream for QuicStream {
    fn reset(&mut self, reason: CloseReason) {
        self.abort(reason);
    }
}

// ---------------------------------------------------------------------------------
// Pending connection

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Role {
    Client,
    Server,
}

/// A TLS-authenticated QUIC connection that is not yet an admitted session.
pub struct PendingConnection {
    link: Arc<Link>,
    endpoint: Option<quinn::Endpoint>,
    role: Role,
    deadline: tokio::time::Instant,
    limits: Limits,
    options: QuicOptions,
    host_budget: Arc<StreamBudget>,
    bound: bool,
    /// Holds one of the listener's `max_pending_handshakes` slots until bind or drop.
    slot: Option<OwnedSemaphorePermit>,
    /// Holds one of the peer's `max_pending_per_peer` slots until bind or drop.
    peer: Option<PeerPermit>,
    _watchdog: AbortOnDrop,
}

impl PendingConnection {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        conn: quinn::Connection,
        endpoint: Option<quinn::Endpoint>,
        role: Role,
        limits: Limits,
        options: QuicOptions,
        host_budget: Arc<StreamBudget>,
        started: tokio::time::Instant,
        slot: Option<OwnedSemaphorePermit>,
        peer: Option<PeerPermit>,
    ) -> Self {
        let link = Link::new(conn, &limits);
        let deadline = started + limits.handshake_timeout();
        let watched = Arc::clone(&link);
        let watchdog = AbortOnDrop(tokio::spawn(async move {
            tokio::time::sleep_until(deadline).await;
            watched.close_local(CloseReason::Timeout);
        }));
        Self {
            link,
            endpoint,
            role,
            deadline,
            limits,
            options,
            host_budget,
            bound: false,
            slot,
            peer,
            _watchdog: watchdog,
        }
    }

    /// The value A05 signs into the admission for `session` on this connection.
    pub fn channel_binding(&self, session: SessionId) -> Result<ChannelBinding, QuicError> {
        self.link.export_binding(session)
    }

    /// The single pre-admission stream for A05's transcript: the client opens it, the
    /// server accepts it. It is outside the stream budget and bounded by the handshake
    /// deadline.
    pub async fn control(&self) -> Result<QuicStream, QuicError> {
        let remaining = self
            .deadline
            .saturating_duration_since(tokio::time::Instant::now());
        let opened = timeout(remaining, async {
            match self.role {
                Role::Client => self.link.conn.open_bi().await,
                Role::Server => self.link.conn.accept_bi().await,
            }
        })
        .await
        .map_err(|_| QuicError::HandshakeTimeout)?;
        let (send, recv) = opened.map_err(|e| map_connection_error(&e))?;
        Ok(QuicStream::new(
            send,
            recv,
            Arc::clone(&self.link),
            Permits {
                _session: None,
                _host: None,
            },
        ))
    }

    /// Refuse this connection with a typed reason (A05 handshake failure). The peer sees
    /// `reason` as the connection close code.
    pub fn refuse(self, reason: CloseReason) {
        self.link.close_local(reason);
    }

    fn reject(self, reason: CloseReason, error: QuicError) -> QuicError {
        self.link.close_local(reason);
        error
    }

    /// Verify `admitted` against this connection and make it a session. Any failure
    /// closes the connection; the admission is consumed either way.
    pub fn bind(self, admitted: AdmittedSession) -> Result<QuicSession, QuicError> {
        self.bind_committed(admitted, || Ok(()))
    }

    /// [`Self::bind`] with an owner commit: `commit` runs after every other admission
    /// check passed and before the generation check and the session opening, so A05
    /// replaces the live session only for one that will bind. A refusal closes the
    /// connection with its reason (`Superseded` reports `StaleGeneration`).
    pub fn bind_committed(
        mut self,
        admitted: AdmittedSession,
        commit: impl FnOnce() -> Result<(), CloseReason>,
    ) -> Result<QuicSession, QuicError> {
        if tokio::time::Instant::now() >= self.deadline {
            return Err(self.reject(CloseReason::Timeout, QuicError::HandshakeTimeout));
        }
        if Instant::now() >= admitted.expires_at {
            return Err(self.reject(CloseReason::Timeout, QuicError::Expired));
        }
        if admitted.negotiated.transport() != Transport::Quic {
            return Err(self.reject(CloseReason::ProtocolError, QuicError::TransportMismatch));
        }
        let Some(negotiated_streams) = admitted.negotiated.max_streams() else {
            return Err(self.reject(CloseReason::ProtocolError, QuicError::Unbound));
        };
        if admitted.negotiated.udp_available() && !self.options.datagrams {
            return Err(self.reject(CloseReason::ProtocolError, QuicError::DatagramsUnsupported));
        }
        if let Some(reason) = admitted.cancel.reason() {
            return Err(self.reject(reason, QuicError::Cancelled(reason)));
        }

        let expected = match self.link.export_binding(admitted.session) {
            Ok(binding) => binding,
            Err(e) => return Err(self.reject(CloseReason::Internal, e)),
        };
        if expected != admitted.channel_binding {
            return Err(self.reject(CloseReason::ProtocolError, QuicError::BindingMismatch));
        }
        let context = match SessionContext::new(
            admitted.session,
            admitted.generation,
            admitted.negotiated,
            self.limits,
            admitted.leases,
        ) {
            Ok(context) => context,
            Err(e) => return Err(self.reject(CloseReason::ProtocolError, QuicError::Leases(e))),
        };
        if self.link.conn.close_reason().is_some() {
            return Err(self.reject(CloseReason::Unavailable, QuicError::Closed));
        }
        if let Err(reason) = commit() {
            let error = match reason {
                CloseReason::Superseded => QuicError::StaleGeneration,
                reason => QuicError::Cancelled(reason),
            };
            return Err(self.reject(reason, error));
        }
        if !admitted.current_generation.is_current(admitted.generation) {
            return Err(self.reject(CloseReason::Superseded, QuicError::StaleGeneration));
        }
        if let Some(reason) = admitted.cancel.reason() {
            return Err(self.reject(reason, QuicError::Cancelled(reason)));
        }

        self.link
            .datagrams
            .store(admitted.negotiated.udp_available(), Ordering::Release);
        self.link.max_datagram_bytes.store(
            admitted.negotiated.max_datagram_bytes().unwrap_or(0) as usize,
            Ordering::Release,
        );
        self.bound = true;
        drop(self.slot.take());
        drop(self.peer.take());
        // Admission verified: open the stream and data windows. The wire allows one
        // extra stream for the control stream, which stays open; excess peer streams
        // beyond the negotiated cap are refused locally and counted.
        let conn = &self.link.conn;
        conn.set_max_concurrent_bi_streams(VarInt::from_u32(
            self.limits.max_streams_per_session().saturating_add(1),
        ));
        conn.set_receive_window(
            VarInt::from_u64(self.limits.max_queued_bytes()).unwrap_or(VarInt::MAX),
        );
        let cap = negotiated_streams.min(self.limits.max_streams_per_session());
        let shared = Arc::new(Shared {
            link: Arc::clone(&self.link),
            session_budget: StreamBudget::new(cap),
            host_budget: Arc::clone(&self.host_budget),
            generation: admitted.generation,
            current: admitted.current_generation,
            rejected: AtomicU64::new(0),
            context: Mutex::new(context),
        });
        let cancel = tokio::spawn(watch_cancel(Arc::clone(&shared), admitted.cancel));
        let supersede = tokio::spawn(watch_generation(Arc::clone(&shared)));
        Ok(QuicSession {
            shared,
            endpoint: self.endpoint.take(),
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
    session_budget: Arc<StreamBudget>,
    host_budget: Arc<StreamBudget>,
    generation: Generation,
    current: CurrentGeneration,
    rejected: AtomicU64,
    context: Mutex<SessionContext>,
}

impl Shared {
    /// The session may start or accept work only while open and current.
    fn live(&self) -> Result<(), StreamError> {
        if let Some(e) = self.link.conn.close_reason() {
            return Err(StreamError::SessionClosed(self.link.reason_for(&e)));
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

/// An admitted QUIC session: the owner of its connection, stream registry and shutdown.
pub struct QuicSession {
    shared: Arc<Shared>,
    endpoint: Option<quinn::Endpoint>,
    _watchers: (AbortOnDrop, AbortOnDrop),
}

impl QuicSession {
    pub fn generation(&self) -> Generation {
        self.shared.generation
    }

    /// Streams currently open in either direction.
    pub fn open_streams(&self) -> u32 {
        self.shared.session_budget.in_use()
    }

    /// Peer-opened streams refused because a cap was full.
    pub fn rejected_streams(&self) -> u64 {
        self.shared.rejected.load(Ordering::Acquire)
    }

    /// The R01 admission state bound to this session, for dispatching decoded frames.
    pub fn context(&self) -> MutexGuard<'_, SessionContext> {
        self.shared
            .context
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Send one bounded QUIC datagram after R01 negotiated UDP for this session.
    pub fn send_datagram(&self, datagram: Vec<u8>) -> Result<(), QuicError> {
        let link = &self.shared.link;
        if !link.datagrams.load(Ordering::Acquire) {
            return Err(QuicError::DatagramsUnsupported);
        }
        if datagram.len() > link.max_datagram_bytes.load(Ordering::Acquire) {
            return Err(QuicError::DatagramTooLarge);
        }
        link.conn
            .send_datagram(datagram.into())
            .map_err(|_| QuicError::DatagramQueueFull)
    }

    /// Receive one QUIC datagram; callers must validate its association envelope.
    pub async fn recv_datagram(&self) -> Result<Vec<u8>, QuicError> {
        let link = &self.shared.link;
        if !link.datagrams.load(Ordering::Acquire) {
            return Err(QuicError::DatagramsUnsupported);
        }
        timeout(link.operation_timeout, link.conn.read_datagram())
            .await
            .map_err(|_| QuicError::DatagramTimeout)?
            .map(|bytes| bytes.to_vec())
            .map_err(|_| QuicError::Closed)
    }

    async fn accept_stream(&self) -> Result<QuicStream, StreamError> {
        loop {
            let (mut send, mut recv) = self
                .shared
                .link
                .conn
                .accept_bi()
                .await
                .map_err(|e| StreamError::SessionClosed(self.shared.link.reason_for(&e)))?;
            self.shared.live()?; // accept-live
            match self.shared.acquire() {
                Ok(permits) => {
                    return Ok(QuicStream::new(
                        send,
                        recv,
                        Arc::clone(&self.shared.link),
                        permits,
                    ));
                }
                Err(_) => {
                    let code = VarInt::from_u32(reason_code(CloseReason::LimitExceeded));
                    let _ = send.reset(code);
                    let _ = recv.stop(code);
                    self.shared.rejected.fetch_add(1, Ordering::AcqRel);
                }
            }
        }
    }

    async fn open_stream(&self) -> Result<QuicStream, StreamError> {
        self.shared.live()?;
        let permits = self.shared.acquire()?;
        let link = &self.shared.link;
        let (send, recv) = timeout(link.operation_timeout, link.conn.open_bi())
            .await
            .map_err(|_| StreamError::Timeout)?
            .map_err(|e| StreamError::SessionClosed(link.reason_for(&e)))?;
        Ok(QuicStream::new(send, recv, Arc::clone(link), permits))
    }

    async fn closed_reason(&self) -> CloseReason {
        let error = self.shared.link.conn.closed().await;
        self.shared.link.reason_for(&error)
    }

    async fn close_session(&self, reason: CloseReason) -> Result<(), StreamError> {
        self.shared.link.close_local(reason);
        timeout(self.shared.link.operation_timeout, async {
            self.shared.session_budget.wait_idle().await;
            if let Some(endpoint) = &self.endpoint {
                endpoint.wait_idle().await;
            }
        })
        .await
        .map_err(|_| StreamError::Timeout)
    }
}

impl ReliableSession for QuicSession {
    type Stream = QuicStream;

    fn datagrams(&self) -> Option<&Self> {
        self.shared
            .link
            .datagrams
            .load(Ordering::Acquire)
            .then_some(self)
    }

    fn open(&self) -> impl Future<Output = Result<QuicStream, StreamError>> + Send {
        self.open_stream()
    }

    fn accept(&self) -> impl Future<Output = Result<QuicStream, StreamError>> + Send {
        self.accept_stream()
    }

    fn close(&self, reason: CloseReason) -> impl Future<Output = Result<(), StreamError>> + Send {
        self.close_session(reason)
    }

    fn closed(&self) -> impl Future<Output = CloseReason> + Send {
        self.closed_reason()
    }
}

impl Drop for QuicSession {
    fn drop(&mut self) {
        self.shared.link.close_local(CloseReason::Cancelled);
    }
}

impl std::fmt::Debug for QuicSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicSession")
            .field("generation", &self.shared.generation)
            .field("open_streams", &self.open_streams())
            .finish_non_exhaustive()
    }
}
