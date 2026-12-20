//! Authenticated connector sessions (work item A05).
//!
//! **Internal and unpublished**, like the R01 wire revision it extends.
//!
//! # Transcript
//!
//! The handshake runs on the single pre-admission control stream of a pending
//! connection (R02 QUIC today, R03 WSS later) through the transport-neutral
//! [`ChannelBinder`] and [`crate::stream::ReliableStream`] traits. Its frames are the R01
//! kinds `Hello`, `Challenge`, `Authenticate`, `HelloAck`, `Admission`, `Ping` and
//! `Close`, in exactly this order (see [`machine`]):
//!
//! 1. Connector → host `Hello`: the transport it actually connected with and whether it
//!    offers datagrams. The transport must equal the connection's own.
//! 2. Host → connector `Challenge`: a fresh random [`crate::transport::SessionId`], a
//!    fresh 32-byte random nonce and its validity (at most 60 seconds). Both sides
//!    derive the connection's [`ChannelBinding`] for that session ID from the TLS 1.3
//!    exporter.
//! 3. Connector → host `Authenticate`: enrollment ID, device public key, the
//!    connector's per-session limits and an Ed25519 signature over
//!    [`device_proof_message`]. That message binds, length delimited behind a purpose
//!    tag: the pinned host key, the device key, the enrollment, the session ID, the
//!    nonce, the channel binding, the wire version, the transport, the datagram offer,
//!    the connector limits and the challenge validity. The host verifies it strictly,
//!    refuses it once the challenge expired, then runs the final active-device check and
//!    allocates the generation in one store transaction ([`SessionOwner`]).
//! 4. Host → connector `HelloAck`: the negotiated capabilities and the minimum of both
//!    sides' limits.
//! 5. Host → connector `Admission`: the session ID, the new generation, its validity (at
//!    most 60 seconds) and a host signature over [`admission_message`], which repeats
//!    the whole transcript plus the generation and negotiated values. The connector
//!    verifies it with the host key it pinned at pairing, so a host on another
//!    connection, for another session, device, transport or negotiation cannot be
//!    substituted. The admission is consumed by value into the transport's `bind`, so it
//!    is single use; it is never accepted for route administration, which takes the
//!    authenticated device key through the A04 store methods instead.
//! 6. Connector → host `Ping` whose nonce is the admitted generation: the connector
//!    verified the admission. The host binds and installs the session only after it, so
//!    a connector that authenticates and then disappears never displaces the live
//!    session. The host consumes this `Ping` as part of the handshake (no `Pong`).
//!
//! Any failure ends the connection with a typed [`CloseReason`]: `ProtocolError`
//! (malformed or out-of-order frame, transport or capability mismatch), `Timeout`
//! (a phase deadline or an expired challenge or admission), `AuthenticationFailed`
//! (malformed key or bad proof; on the connector, a bad admission),
//! `NotEnrolled` (no such enrollment for the proven key: unknown and foreign are
//! identical), `PendingApproval` (retried), `ApprovalExpired` (terminal: the
//! approval window passed), `Revoked`, `Superseded` or `Internal`. A connector
//! learns an enrollment's status only after proving its key, as A02 allows. No
//! authentication or policy failure permits transport fallback
//! ([`HandshakeError::permits_fallback`]).
//!
//! # Ownership
//!
//! [`SessionOwner`] is the single owner of live sessions: one active connector per
//! enrollment, ordered by a durable, strictly increasing generation. Issuance only
//! registers a pending session; it replaces the live one when its transport binds
//! ([`bind_quic`]), so a newer handshake that authenticates but never binds leaves the
//! live session in place. On activation the older session is cancelled and closed with
//! `Superseded` promptly (its `CurrentGeneration` moves on), and its cleanup is awaited
//! up to a bound. Revocation work (`WorkKind::Disconnect`) cancels the enrollment's
//! live and pending sessions with `Revoked` and retires its generation.
//! [`SessionOwner::shutdown`] fences issuance and activation before cancelling, so no
//! session is installed after it. Runtime workers receive a [`SessionHandle`] with
//! per-session cancellation, never a global token.

pub mod machine;

mod handshake;
mod owner;
mod peers;
mod quic;
mod reconnect;
mod store;
mod wss;

pub use handshake::{ConnectorAdmission, ConnectorAuthenticator, HostAdmission, HostAuthenticator};
pub use owner::{SessionHandle, SessionOwner, serve_until_closed};
pub use peers::{PeerLimiter, PeerPermit};
pub use quic::{accept_quic, bind_quic, connect_quic};
pub use reconnect::{MAX_RECONNECT_DELAY, ReconnectPolicy};
pub use store::SessionIssue;
pub use wss::{accept_wss, bind_wss, connect_wss};

pub use crate::quic::ChannelBinding;

use crate::identity::{EnrollmentId, PublicKey, push_bytes};
use crate::transport::{CloseReason, Generation, SessionId, Transport, WIRE_VERSION};
use std::fmt;
use std::time::Duration;

/// Longest a challenge or an admission may stay valid.
pub const MAX_PROOF_WINDOW: Duration = Duration::from_secs(60);

const DEVICE_PROOF_TAG: &[u8] = b"bunny-hole/session-proof/v2";
const ADMISSION_TAG: &[u8] = b"bunny-hole/session-admission/v2";

/// The connection-specific value both sides sign into the transcript. Implemented by
/// each transport's pending connection.
pub trait ChannelBinder {
    /// The transport this connection actually uses.
    fn transport(&self) -> Transport;
    /// The TLS-exporter binding of this connection for `session`, or `None` when it
    /// cannot be derived.
    fn channel_binding(&self, session: SessionId) -> Option<ChannelBinding>;
}

/// The connector's hybrid device key. Implemented for [`crate::identity::HostIdentity`];
/// C02 owns its storage.
pub trait DeviceSigner {
    fn device_key(&self) -> PublicKey;
    fn sign_proof(&self, message: &[u8]) -> crate::identity::Signature;
}

impl DeviceSigner for crate::identity::HostIdentity {
    fn device_key(&self) -> PublicKey {
        self.public_key()
    }

    fn sign_proof(&self, message: &[u8]) -> crate::identity::Signature {
        self.sign(message)
    }
}

/// Handshake deadlines and validity windows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandshakeConfig {
    phase_timeout: Duration,
    challenge_ttl: Duration,
    admission_ttl: Duration,
}

impl Default for HandshakeConfig {
    fn default() -> Self {
        Self {
            phase_timeout: Duration::from_secs(5),
            challenge_ttl: Duration::from_secs(30),
            admission_ttl: Duration::from_secs(30),
        }
    }
}

impl HandshakeConfig {
    /// Every value non-zero; the challenge and admission windows at most
    /// [`MAX_PROOF_WINDOW`] and whole milliseconds.
    pub fn new(
        phase_timeout: Duration,
        challenge_ttl: Duration,
        admission_ttl: Duration,
    ) -> Option<Self> {
        let window = |d: Duration| {
            !d.is_zero() && d <= MAX_PROOF_WINDOW && d.subsec_nanos().is_multiple_of(1_000_000)
        };
        (!phase_timeout.is_zero()
            && phase_timeout <= MAX_PROOF_WINDOW
            && window(challenge_ttl)
            && window(admission_ttl))
        .then_some(Self {
            phase_timeout,
            challenge_ttl,
            admission_ttl,
        })
    }

    /// Bound on each awaited read or write of one handshake phase.
    pub fn phase_timeout(&self) -> Duration {
        self.phase_timeout
    }

    pub fn challenge_ttl(&self) -> Duration {
        self.challenge_ttl
    }

    pub fn admission_ttl(&self) -> Duration {
        self.admission_ttl
    }
}

pub(crate) fn millis(d: Duration) -> u32 {
    u32::try_from(d.as_millis()).unwrap_or(u32::MAX)
}

/// Why a handshake failed. Carries no peer-supplied value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandshakeError {
    /// A phase deadline passed, or the challenge or admission expired.
    Timeout,
    /// Malformed or out-of-order frame, or a transport or capability mismatch.
    Protocol,
    /// Malformed key or failed proof (on the connector: a failed host admission).
    AuthenticationFailed,
    /// No enrollment with that ID belongs to the proven key.
    NotEnrolled,
    /// The enrollment is still awaiting owner approval; retry later.
    PendingApproval,
    /// The approval window passed without approval. Terminal: enroll again.
    ApprovalExpired,
    Revoked,
    /// A newer session for the enrollment exists.
    Superseded,
    /// The peer ended the handshake with this reason.
    Refused(CloseReason),
    /// The connection was lost before the host sent its challenge.
    Unreachable,
    /// The connection was lost after the challenge.
    Lost,
    /// The host's session owner is shut down and issues no session.
    ShuttingDown,
    /// Entropy, channel binding or store failure.
    Internal,
}

impl HandshakeError {
    /// The reason this side closes the connection with.
    pub fn close_reason(&self) -> CloseReason {
        match self {
            Self::Timeout => CloseReason::Timeout,
            Self::Protocol => CloseReason::ProtocolError,
            Self::AuthenticationFailed => CloseReason::AuthenticationFailed,
            Self::NotEnrolled => CloseReason::NotEnrolled,
            Self::PendingApproval => CloseReason::PendingApproval,
            Self::ApprovalExpired => CloseReason::ApprovalExpired,
            Self::Revoked => CloseReason::Revoked,
            Self::Superseded => CloseReason::Superseded,
            Self::Refused(reason) => *reason,
            Self::Unreachable | Self::Lost => CloseReason::Unavailable,
            Self::ShuttingDown => CloseReason::Unavailable,
            Self::Internal => CloseReason::Internal,
        }
    }

    /// A transport fallback (R03) is allowed only when the connection was lost before
    /// any authentication step; never after an identity, policy or protocol outcome.
    pub fn permits_fallback(&self) -> bool {
        matches!(self, Self::Unreachable)
    }

    /// Whether a connector should reconnect (with backoff and a fresh proof). Identity,
    /// policy and protocol outcomes are final; a superseded connector stops instead of
    /// fighting its replacement.
    pub fn permits_retry(&self) -> bool {
        match self {
            Self::Timeout
            | Self::Unreachable
            | Self::Lost
            | Self::ShuttingDown
            | Self::Internal => true,
            Self::PendingApproval => true,
            Self::Protocol
            | Self::AuthenticationFailed
            | Self::NotEnrolled
            | Self::ApprovalExpired
            | Self::Revoked
            | Self::Superseded => false,
            Self::Refused(reason) => reason_permits_retry(*reason),
        }
    }
}

fn reason_permits_retry(reason: CloseReason) -> bool {
    match reason {
        CloseReason::Normal
        | CloseReason::Cancelled
        | CloseReason::Timeout
        | CloseReason::LimitExceeded
        | CloseReason::Unavailable
        | CloseReason::Internal
        | CloseReason::PendingApproval => true,
        CloseReason::Revoked
        | CloseReason::Superseded
        | CloseReason::RouteGone
        | CloseReason::ProtocolError
        | CloseReason::AuthenticationFailed
        | CloseReason::NotEnrolled
        | CloseReason::ApprovalExpired => false,
    }
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => f.write_str("handshake deadline exceeded"),
            Self::Protocol => f.write_str("handshake protocol error"),
            Self::AuthenticationFailed => f.write_str("authentication failed"),
            Self::NotEnrolled => f.write_str("not enrolled"),
            Self::PendingApproval => f.write_str("enrollment awaits approval"),
            Self::ApprovalExpired => f.write_str("enrollment approval window expired"),
            Self::Revoked => f.write_str("enrollment revoked"),
            Self::Superseded => f.write_str("superseded by a newer session"),
            Self::Refused(reason) => write!(f, "refused by peer ({reason:?})"),
            Self::Unreachable => f.write_str("connection lost before the challenge"),
            Self::Lost => f.write_str("connection lost during the handshake"),
            Self::ShuttingDown => f.write_str("host is shutting down"),
            Self::Internal => f.write_str("internal handshake failure"),
        }
    }
}

impl std::error::Error for HandshakeError {}

/// Everything both signatures bind. Built independently by each side from what it
/// sent and received; any difference makes verification fail.
#[derive(Clone)]
pub struct Transcript {
    pub host: PublicKey,
    pub device: PublicKey,
    pub enrollment: EnrollmentId,
    pub session: SessionId,
    pub nonce: [u8; 32],
    pub binding: ChannelBinding,
    pub transport: Transport,
    pub offer_datagrams: bool,
    pub connector_max_streams: u32,
    pub connector_max_datagram_bytes: u32,
    pub challenge_ms: u32,
}

impl fmt::Debug for Transcript {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Transcript(..)")
    }
}

fn transcript_bytes(tag: &[u8], t: &Transcript) -> Vec<u8> {
    let mut m = Vec::with_capacity(256);
    push_bytes(&mut m, tag);
    m.extend_from_slice(t.host.as_bytes());
    m.extend_from_slice(t.device.as_bytes());
    m.extend_from_slice(t.enrollment.as_bytes());
    m.extend_from_slice(t.session.as_bytes());
    m.extend_from_slice(&t.nonce);
    m.extend_from_slice(t.binding.as_bytes());
    m.push(WIRE_VERSION);
    m.push(t.transport.code());
    m.push(u8::from(t.offer_datagrams));
    m.extend_from_slice(&t.connector_max_streams.to_be_bytes());
    m.extend_from_slice(&t.connector_max_datagram_bytes.to_be_bytes());
    m.extend_from_slice(&t.challenge_ms.to_be_bytes());
    m
}

/// Exact bytes the device signs to answer a challenge.
pub fn device_proof_message(t: &Transcript) -> Vec<u8> {
    transcript_bytes(DEVICE_PROOF_TAG, t)
}

/// What the host admits, beyond the transcript.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdmissionTerms {
    pub generation: Generation,
    pub datagrams: bool,
    pub max_streams: u32,
    pub max_datagram_bytes: u32,
    pub admission_ms: u32,
}

/// Exact bytes the host signs to admit the session.
pub fn admission_message(t: &Transcript, terms: &AdmissionTerms) -> Vec<u8> {
    let mut m = transcript_bytes(ADMISSION_TAG, t);
    m.extend_from_slice(&terms.generation.get().to_be_bytes());
    m.push(u8::from(terms.datagrams));
    m.extend_from_slice(&terms.max_streams.to_be_bytes());
    m.extend_from_slice(&terms.max_datagram_bytes.to_be_bytes());
    m.extend_from_slice(&terms.admission_ms.to_be_bytes());
    m
}

pub(crate) mod heartbeat;
