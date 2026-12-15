//! QUIC session establishment and stream framing (work item R02).
//!
//! **Internal and unpublished**, like the R01 wire revision it carries. Nothing here
//! implies a Bunny endpoint, Anycast address or public listener exists.
//!
//! # Lifecycle
//!
//! 1. TLS 1.3 over QUIC with an **explicit trust root** ([`TrustRoot`]); no system or
//!    webpki roots are compiled in. The server proves its certificate; the device is
//!    authenticated later by A05, never by TLS.
//! 2. The listener or connector returns a [`PendingConnection`] within
//!    `Limits::handshake_timeout`. Until it is bound the peer may open exactly one
//!    bidirectional stream (the control stream), the connection receive window is one
//!    stream window. The listener answers every first packet with a stateless QUIC
//!    Retry, so no state is kept for a source address before validation; a validated
//!    connection then takes one of its peer's `max_pending_per_peer` slots and, only
//!    after that, one of the global `max_pending_handshakes` slots, and holds both until
//!    bind or drop. Excess is refused at the first validated packet, so one peer cannot
//!    exhaust the global slots. It carries a single control stream
//!    ([`PendingConnection::control`]) on which A05 runs its challenge and admission
//!    transcript ([`crate::session::accept_quic`], [`crate::session::connect_quic`]);
//!    a failed handshake is closed with its typed reason
//!    ([`PendingConnection::refuse`]). The whole pending phase is bounded by the same handshake deadline: a
//!    connection that is not bound in time is closed with `CloseReason::Timeout`.
//! 3. A05 hands the result back as an [`AdmittedSession`] and
//!    [`PendingConnection::bind`] verifies it against **this** connection and yields a
//!    [`QuicSession`]. Every check failing closes the connection.
//!
//! # What A05 must supply ([`AdmittedSession`])
//!
//! * `session`, `generation`: the new session's identity and its generation, already
//!   incremented by the single session owner.
//! * `current_generation`: the owner's shared [`CurrentGeneration`]. A session that no
//!   longer holds `generation` is closed with `Superseded` promptly by a watcher (all
//!   its streams fail, no further bytes are delivered), and `open`/`accept` refuse
//!   work in the interim. Only the owner advances it.
//! * `negotiated`: [`Negotiated`] after `Capabilities::negotiate` and
//!   `Negotiated::with_ack`, with `Transport::Quic`. Datagrams are refused unless the
//!   endpoint was configured with `QuicOptions::datagrams`.
//! * `leases`: the A06 leases, validated here by building the R01 `SessionContext`.
//! * `channel_binding`: obtained from [`PendingConnection::channel_binding`] for the
//!   same `session` and **signed into the host admission** (and the device proof), so an
//!   admission earned on one connection cannot be bound to another or to another
//!   session. It is derived from the TLS 1.3 exporter and is not a secret.
//! * `expires_at`: the admission's monotonic expiry (at most the 60 second window).
//! * `cancel`: a [`CancelToken`] whose trigger A05 keeps. Cancelling, or dropping the
//!   trigger, closes the connection and every stream; a token already cancelled (for
//!   example by revocation during the handshake) makes `bind` fail.
//!
//! The admission is consumed by value, so it cannot be bound twice.
//!
//! # Limits
//!
//! `max_concurrent_streams` is a host-wide [`StreamBudget`] shared by every session of a
//! listener (or connector); `max_streams_per_session` (lowered by the negotiated
//! `max_streams`) caps streams in both directions per session. Excess local opens fail
//! with `StreamError::LimitExceeded`; excess peer opens are reset with
//! `CloseReason::LimitExceeded` and counted ([`QuicSession::rejected_streams`]). Windows
//! are sized from `max_queued_bytes` and `max_stream_frame_bytes`, so unread data and
//! unsent queued data are bounded and writers pend instead of buffering. Idle timeout
//! detects dead peers (with keep-alive at a third of it); a write that makes no progress
//! for `operation_timeout` fails.
//!
//! # Not covered here
//!
//! No unidirectional streams, 0-RTT or session resumption, datagram handling (R06),
//! address-validation retry. [`QuicListener::bind_loopback`] remains the local test
//! adapter; a host may use [`QuicListener::bind_addr`] only with explicit configuration.
//! This does not establish Bunny endpoint readiness. No `Debug` or error output includes certificates,
//! keys, peer addresses, host names or the channel binding.

mod conn;
mod endpoint;
mod tls;

pub use conn::{PendingConnection, QuicSession, QuicStream};
pub use endpoint::{QuicConnector, QuicListener};
pub use tls::{ServerTls, TrustRoot};

use crate::transport::{AdmitError, CloseReason, Generation, Negotiated, RouteLease, SessionId};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;
use tokio::sync::{Notify, watch};

/// ALPN protocol identifier of wire revision 1 over QUIC.
pub const ALPN: &[u8] = b"bunny-hole/1";

/// Endpoint-level options fixed before any admission exists.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuicOptions {
    /// Enable QUIC datagrams (R06). Off by default; a negotiation that needs datagrams
    /// is refused when off.
    pub datagrams: bool,
    /// Upper bound on pending connections (address-validated, until bind or drop).
    /// Excess is refused.
    pub max_pending_handshakes: u32,
    /// Upper bound on pending connections from one peer (an IPv4 address or an IPv6
    /// /64), counted from the Retry-validated first packet, before the global slot,
    /// until bind or drop. Excess is refused.
    pub max_pending_per_peer: u32,
}

impl Default for QuicOptions {
    fn default() -> Self {
        Self {
            datagrams: false,
            max_pending_handshakes: 64,
            max_pending_per_peer: 8,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuicError {
    /// Invalid TLS material or options.
    Config(&'static str),
    /// The configured socket could not be bound.
    Bind,
    /// The handshake (or the pending-admission phase) outlived its deadline.
    HandshakeTimeout,
    /// The peer certificate was rejected or TLS failed.
    Tls,
    /// The QUIC handshake failed for another reason (a protocol-level failure).
    Handshake,
    /// The listener or endpoint is closed, or the peer's path reset the connection.
    Closed,
    /// The peer closed the connection deliberately, with this reason. Only
    /// [`CloseReason::Unavailable`] means the transport is unavailable; every other reason
    /// is the peer's decision and must not be routed around.
    PeerClosed(CloseReason),
    /// The admission expired before it was bound.
    Expired,
    /// The admitted generation is no longer current.
    StaleGeneration,
    /// The admission was not issued for this connection and session.
    BindingMismatch,
    /// The negotiated transport is not QUIC.
    TransportMismatch,
    /// `Negotiated::with_ack` was not applied.
    Unbound,
    /// The admission needs datagrams but the endpoint has them disabled.
    DatagramsUnsupported,
    /// One datagram exceeds the negotiated size.
    DatagramTooLarge,
    /// The bounded QUIC datagram queue is full or did not make progress in time.
    DatagramQueueFull,
    /// No inbound QUIC datagram arrived before the operation deadline.
    DatagramTimeout,
    /// The lease set is inconsistent.
    Leases(AdmitError),
    /// The session was cancelled (for example revoked) before it was bound.
    Cancelled(CloseReason),
}

impl fmt::Display for QuicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(what) => write!(f, "invalid QUIC configuration: {what}"),
            Self::Bind => f.write_str("could not bind the QUIC socket"),
            Self::HandshakeTimeout => f.write_str("handshake deadline exceeded"),
            Self::Tls => f.write_str("TLS handshake failed"),
            Self::Handshake => f.write_str("QUIC handshake failed"),
            Self::Closed => f.write_str("endpoint closed"),
            Self::PeerClosed(r) => write!(f, "peer closed the connection ({r:?})"),
            Self::Expired => f.write_str("admission expired"),
            Self::StaleGeneration => f.write_str("admission generation is stale"),
            Self::BindingMismatch => f.write_str("admission does not match this connection"),
            Self::TransportMismatch => f.write_str("negotiated transport is not QUIC"),
            Self::Unbound => f.write_str("negotiation lacks acknowledged limits"),
            Self::DatagramsUnsupported => f.write_str("datagrams are not enabled on this endpoint"),
            Self::DatagramTooLarge => f.write_str("datagram exceeds the negotiated size"),
            Self::DatagramQueueFull => f.write_str("datagram queue is full"),
            Self::DatagramTimeout => f.write_str("datagram receive deadline exceeded"),
            Self::Leases(e) => write!(f, "invalid leases: {e}"),
            Self::Cancelled(r) => write!(f, "session cancelled before bind ({r:?})"),
        }
    }
}

impl std::error::Error for QuicError {}

// ---------------------------------------------------------------------------------
// Reason codes

/// Application error code carried on the wire for a [`CloseReason`]. Exhaustive, so a new
/// reason fails compilation here. Zero is never used, so "unspecified" stays distinct.
pub(crate) fn reason_code(reason: CloseReason) -> u32 {
    match reason {
        CloseReason::Normal => 1,
        CloseReason::Cancelled => 2,
        CloseReason::Timeout => 3,
        CloseReason::Revoked => 4,
        CloseReason::Superseded => 5,
        CloseReason::RouteGone => 6,
        CloseReason::LimitExceeded => 7,
        CloseReason::ProtocolError => 8,
        CloseReason::Unavailable => 9,
        CloseReason::Internal => 10,
        CloseReason::AuthenticationFailed => 11,
        CloseReason::NotEnrolled => 12,
        CloseReason::PendingApproval => 13,
        CloseReason::ApprovalExpired => 14,
    }
}

/// Unknown or unspecified peer codes are a protocol violation, never silently "normal".
pub(crate) fn reason_from_code(code: u64) -> CloseReason {
    match code {
        1 => CloseReason::Normal,
        2 => CloseReason::Cancelled,
        3 => CloseReason::Timeout,
        4 => CloseReason::Revoked,
        5 => CloseReason::Superseded,
        6 => CloseReason::RouteGone,
        7 => CloseReason::LimitExceeded,
        9 => CloseReason::Unavailable,
        10 => CloseReason::Internal,
        11 => CloseReason::AuthenticationFailed,
        12 => CloseReason::NotEnrolled,
        13 => CloseReason::PendingApproval,
        14 => CloseReason::ApprovalExpired,
        _ => CloseReason::ProtocolError,
    }
}

// ---------------------------------------------------------------------------------
// Admission inputs

/// Connection-unique value derived from the TLS 1.3 exporter and a session id. Not a
/// secret, but never printed.
#[derive(Clone, Copy, Eq)]
pub struct ChannelBinding([u8; 32]);

impl ChannelBinding {
    /// For A05 to sign into the admission, and for fixtures.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl PartialEq for ChannelBinding {
    fn eq(&self, other: &Self) -> bool {
        // Fold every byte so timing does not reveal the first difference.
        self.0
            .iter()
            .zip(&other.0)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    }
}

impl fmt::Debug for ChannelBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChannelBinding(..)")
    }
}

/// The session owner's live generation counter, observable so sessions close promptly
/// when replaced. [`CurrentGeneration::advance`] belongs to A05's single owner.
#[derive(Clone, Debug)]
pub struct CurrentGeneration(Arc<watch::Sender<u64>>);

impl CurrentGeneration {
    pub fn new(generation: Generation) -> Self {
        Self(Arc::new(watch::channel(generation.get()).0))
    }

    /// No generation is current any more (the enrollment was revoked). Terminal: a
    /// later `advance` cannot revive it.
    pub fn retire(&self) {
        self.0.send_if_modified(|current| {
            if *current == u64::MAX {
                false
            } else {
                *current = u64::MAX;
                true
            }
        });
    }

    /// Move forward only; a lower or equal value is ignored.
    pub fn advance(&self, generation: Generation) {
        self.0.send_if_modified(|current| {
            if generation.get() > *current {
                *current = generation.get();
                true
            } else {
                false
            }
        });
    }

    pub fn is_current(&self, generation: Generation) -> bool {
        *self.0.borrow() == generation.get()
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<u64> {
        self.0.subscribe()
    }
}

/// Cancels one session. Kept by A05; dropping it also cancels (fail closed).
#[derive(Debug)]
pub struct CancelTrigger(watch::Sender<Option<CloseReason>>);

/// What runtime workers hold: observe cancellation, never trigger it.
#[derive(Clone, Debug)]
pub struct CancelToken(watch::Receiver<Option<CloseReason>>);

impl CancelTrigger {
    /// First reason wins.
    pub fn cancel(&self, reason: CloseReason) {
        self.0.send_if_modified(|current| {
            if current.is_none() {
                *current = Some(reason);
                true
            } else {
                false
            }
        });
    }
}

impl CancelToken {
    pub fn is_cancelled(&self) -> bool {
        self.0.borrow().is_some()
    }

    /// The reason, once cancelled.
    pub fn reason(&self) -> Option<CloseReason> {
        *self.0.borrow()
    }

    /// Resolves with the reason when cancelled; a dropped trigger counts as `Cancelled`.
    pub async fn cancelled(&mut self) -> CloseReason {
        loop {
            if let Some(reason) = *self.0.borrow_and_update() {
                return reason;
            }
            if self.0.changed().await.is_err() {
                return self.0.borrow().unwrap_or(CloseReason::Cancelled);
            }
        }
    }
}

pub fn cancel_pair() -> (CancelTrigger, CancelToken) {
    let (tx, rx) = watch::channel(None);
    (CancelTrigger(tx), CancelToken(rx))
}

/// Everything A05 verified, handed to [`PendingConnection::bind`] by value.
pub struct AdmittedSession {
    pub session: SessionId,
    pub generation: Generation,
    pub current_generation: CurrentGeneration,
    pub negotiated: Negotiated,
    pub leases: Vec<RouteLease>,
    pub channel_binding: ChannelBinding,
    pub expires_at: Instant,
    pub cancel: CancelToken,
}

impl fmt::Debug for AdmittedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdmittedSession")
            .field("session", &self.session)
            .field("generation", &self.generation)
            .field("negotiated", &self.negotiated)
            .field("leases", &self.leases.len())
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------------
// Stream budget

/// A counted, fail-fast capacity: the host-wide `max_concurrent_streams` or one session's
/// cap. Permits release on drop, including when an owner panics or is cancelled.
#[derive(Debug)]
pub struct StreamBudget {
    rejected: std::sync::atomic::AtomicU64,
    used: AtomicU32,
    max: u32,
    idle: Notify,
}

impl StreamBudget {
    pub fn new(max: u32) -> Arc<Self> {
        Arc::new(Self {
            used: AtomicU32::new(0),
            rejected: Default::default(),
            max,
            idle: Notify::new(),
        })
    }

    pub fn host(limits: &crate::transport::Limits) -> Arc<Self> {
        Self::new(limits.max_concurrent_streams())
    }

    pub fn try_acquire(self: &Arc<Self>) -> Option<StreamPermit> {
        self.used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                (used < self.max).then_some(used + 1)
            })
            .inspect_err(|_| {
                self.rejected.fetch_add(1, Ordering::Relaxed);
            })
            .ok()
            .map(|_| StreamPermit(Arc::clone(self)))
    }

    pub(crate) fn rejected(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }

    pub fn in_use(&self) -> u32 {
        self.used.load(Ordering::Acquire)
    }

    /// Resolves once no permit is outstanding.
    pub async fn wait_idle(&self) {
        loop {
            let mut notified = std::pin::pin!(self.idle.notified());
            notified.as_mut().enable();
            if self.in_use() == 0 {
                return;
            }
            notified.await;
        }
    }
}

#[derive(Debug)]
pub struct StreamPermit(Arc<StreamBudget>);

impl Drop for StreamPermit {
    fn drop(&mut self) {
        if self.0.used.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

/// Aborts its task on drop so no helper task outlives its owner.
pub(crate) struct AbortOnDrop(pub(crate) tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}
