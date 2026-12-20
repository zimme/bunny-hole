//! Transport contracts and resource limits (work item R01).
//!
//! **Internal and unpublished.** Wire revision 1 exists only so the host and connector
//! built from the same tree can talk to each other. It is not a public API, carries no
//! compatibility promise and may change without notice.
//!
//! This module is crate-independent, std-only, performs no I/O beyond reading from a
//! caller-supplied [`std::io::Read`], and opens no sockets.
//!
//! # Frame layout
//!
//! ```text
//! version: u8 | kind: u8 | payload length: u32 BE | payload
//! ```
//!
//! The payload is a list of fields `tag: u8 | length: u16 BE | value`. A tag with the high
//! bit set is optional and an unknown optional field is skipped. An unknown mandatory
//! tag, a duplicate known tag, a known tag not allowed for the message kind and a missing
//! required tag are all errors. The declared payload length is checked against the
//! configured cap before any payload storage is allocated.
//!
//! # Binding
//!
//! Authenticated identity, session generation and route authorization are **never** frame
//! fields. The host builds a [`SessionContext`] from the A05 session handle (session,
//! generation, negotiated capabilities) and the A06 leases, and every peer message is
//! admitted through it. A stream or association can only name a route the context holds
//! a lease for, with the exact public endpoint the lease grants. [`SessionId`] is an
//! identifier, not a credential; it must never authenticate anything.
//!
//! No `Debug`, `Display` or error output includes peer-supplied strings or viewer
//! addresses.
//!
//! # Session handshake (A05)
//!
//! Kinds 10–12 carry the A05 transcript on the control stream. The order, the signed
//! messages and the phase deadlines are specified and enforced in [`crate::session`]:
//!
//! ```text
//! connector                                host
//!   Hello { transport, datagrams }   --->                       (offer)
//!                                    <---  Challenge { session, nonce, expires_in_ms }
//!   Authenticate { enrollment, device key, max_streams,
//!                  max_datagram_bytes, signature }  --->
//!                                    <---  HelloAck { negotiated capabilities, limits }
//!                                    <---  Admission { session, generation,
//!                                                      expires_in_ms, signature }
//! ```
//!
//! `HelloAck` carries the **negotiated** result, never an offer: its transport equals
//! the connector's, it has datagrams only if both sides offered them, and its limits
//! are the minimum of the host's and the connector's (sent in `Authenticate`). Both
//! sides build the same [`Negotiated`] from it ([`Capabilities::bind_ack`]). A failed
//! handshake ends with `Close` carrying a typed [`CloseReason`]; a superseded session
//! is closed with [`CloseReason::Superseded`]. Identity is still never trusted from a
//! frame: the device key and enrollment in `Authenticate` only select what the
//! signature must prove, and the host rechecks them against its store.

use crate::Endpoint;
use std::collections::BTreeSet;
use std::fmt;
use std::io::Read;
use std::net::IpAddr;
use std::num::{NonZeroU16, NonZeroU64};
use std::time::Duration;

/// First wire revision (internal, unpublished).
pub const WIRE_VERSION: u8 = 1;
/// Version byte, kind byte and four length bytes.
pub const HEADER_LEN: usize = 6;
/// Largest valid numeric identifier (fits a QUIC variable-length integer).
pub const MAX_ID: u64 = (1 << 62) - 1;
/// Longest validity a challenge or admission may carry: 60 seconds.
pub const MAX_PROOF_WINDOW_MS: u32 = 60_000;

/// Slack above the largest legitimate payload of a kind, reserved for future optional
/// fields a receiver would skip. Anything beyond it is rejected before it is read.
const OPTIONAL_SLACK: u32 = 64;

/// Largest legitimate payload of each kind: every field present at its maximum size
/// (3 bytes of field header each). A hostname is at most 253 bytes, a viewer 16.
const fn kind_payload_max(kind: u8) -> u32 {
    match kind {
        1 => 8,                                     // Hello
        2 => 22,                                    // HelloAck
        3 | 4 => 11,                                // Ping, Pong
        5 => 11 + 11 + 4 + (3 + 253) + 19,          // StreamOpen
        6 | 8 => 15,                                // StreamClose, AssociationClose
        7 => 27,                                    // AssociationOpen
        9 => 4,                                     // Close
        10 => 19 + 35 + 7,                          // Challenge
        11 => 19 + (3 + 1984) + 7 + 7 + (3 + 3373), // Authenticate
        12 => 19 + 11 + 7 + (3 + 3373),             // Admission
        _ => 0,
    }
}

/// Smallest permitted `max_control_frame_bytes`: every legitimate control frame fits.
pub const MIN_CONTROL_FRAME_BYTES: u32 = kind_payload_max(11);

/// Effective payload cap for a kind: the configured cap and the per-kind cap.
fn payload_cap(kind: u8, limits: &Limits) -> u32 {
    limits
        .max_control_frame_bytes()
        .min(kind_payload_max(kind) + OPTIONAL_SLACK)
}

// ---------------------------------------------------------------------------------
// Identifiers

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdError {
    Zero,
    OutOfRange,
}

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Zero => "identifier must be non-zero",
            Self::OutOfRange => "identifier out of range",
        })
    }
}

impl std::error::Error for IdError {}

macro_rules! numeric_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(NonZeroU64);

        impl $name {
            pub fn new(value: u64) -> Result<Self, IdError> {
                if value > MAX_ID {
                    return Err(IdError::OutOfRange);
                }
                NonZeroU64::new(value).map(Self).ok_or(IdError::Zero)
            }

            pub fn get(self) -> u64 {
                self.0.get()
            }
        }
    };
}

numeric_id!(
    /// Session counter incremented by the session owner (A05) on every replacement.
    Generation
);
numeric_id!(
    /// Immutable route identity (A06). Distinct from any revision.
    RouteId
);
numeric_id!(
    /// Peer-allocated stream identity, strictly increasing within a session.
    StreamId
);
numeric_id!(
    /// Peer-allocated UDP association identity, strictly increasing within a session.
    AssociationId
);

/// Opaque 128-bit session identity assigned by the host. Not a credential.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SessionId([u8; 16]);

impl SessionId {
    pub fn new(bytes: [u8; 16]) -> Result<Self, IdError> {
        if bytes == [0; 16] {
            return Err(IdError::Zero);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionId(")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

// ---------------------------------------------------------------------------------
// Capabilities

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    Quic,
    Wss,
}

impl Transport {
    /// The one byte encoding every signed or framed structure uses: the R01 `Hello`
    /// capability, the A05 session transcript and the C02 discovery descriptor.
    pub const fn code(self) -> u8 {
        match self {
            Self::Quic => 1,
            Self::Wss => 2,
        }
    }

    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Quic),
            2 => Some(Self::Wss),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapabilityError {
    /// WSS cannot carry datagrams.
    DatagramsNeedQuic,
    TransportMismatch,
    /// HelloAck values inconsistent with the capability or the local limits.
    InvalidAck,
}

impl fmt::Display for CapabilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DatagramsNeedQuic => "datagrams require the QUIC transport",
            Self::TransportMismatch => "peers use different transports",
            Self::InvalidAck => "acknowledged limits are inconsistent or exceed local limits",
        })
    }
}

impl std::error::Error for CapabilityError {}

/// What one side offers on the transport it actually connected with.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capabilities {
    transport: Transport,
    datagrams: bool,
}

impl Capabilities {
    pub fn new(transport: Transport, datagrams: bool) -> Result<Self, CapabilityError> {
        if datagrams && transport != Transport::Quic {
            return Err(CapabilityError::DatagramsNeedQuic);
        }
        Ok(Self {
            transport,
            datagrams,
        })
    }

    pub fn transport(&self) -> Transport {
        self.transport
    }

    pub fn datagrams(&self) -> bool {
        self.datagrams
    }

    /// Fallback between transports is a separate, pre-authentication decision; a session
    /// never silently changes transport, so differing transports are rejected.
    pub fn negotiate(&self, peer: &Capabilities) -> Result<Negotiated, CapabilityError> {
        if self.transport != peer.transport {
            return Err(CapabilityError::TransportMismatch);
        }
        Ok(Negotiated {
            transport: self.transport,
            datagrams: self.datagrams && peer.datagrams,
            max_streams: None,
            max_datagram_bytes: None,
        })
    }

    /// The connector's view of a received `HelloAck`: `self` is what it offered. The
    /// acknowledged capabilities must be a negotiation of that offer (same transport,
    /// datagrams only if offered) and the limits must be within the local ones.
    pub fn bind_ack(
        &self,
        ack: &Capabilities,
        local: &Limits,
        max_streams: u32,
        max_datagram_bytes: u32,
    ) -> Result<Negotiated, CapabilityError> {
        if ack.datagrams && !self.datagrams {
            return Err(CapabilityError::InvalidAck);
        }
        self.negotiate(ack)?
            .with_ack(local, max_streams, max_datagram_bytes)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Negotiated {
    transport: Transport,
    datagrams: bool,
    /// Effective per-session open cap, set by [`Negotiated::with_ack`].
    max_streams: Option<u32>,
    /// Effective datagram size, set by [`Negotiated::with_ack`].
    max_datagram_bytes: Option<u32>,
}

impl Negotiated {
    pub fn transport(&self) -> Transport {
        self.transport
    }

    /// Reliable streams (HTTP and TCP) are available on every transport.
    pub fn streams_available(&self) -> bool {
        true
    }

    /// UDP is unavailable unless bounded datagrams were negotiated.
    pub fn udp_available(&self) -> bool {
        self.datagrams
    }

    /// Bind the peer's HelloAck values. The peer's numbers must be consistent with the
    /// negotiated datagram capability and within the local limits; the effective values
    /// are the minimum of local and peer.
    pub fn with_ack(
        mut self,
        local: &Limits,
        max_streams: u32,
        max_datagram_bytes: u32,
    ) -> Result<Self, CapabilityError> {
        if max_streams == 0
            || max_streams > local.max_streams_per_session()
            || (max_datagram_bytes > 0) != self.datagrams
            || max_datagram_bytes > local.max_datagram_bytes()
        {
            return Err(CapabilityError::InvalidAck);
        }
        self.max_streams = Some(max_streams.min(local.max_streams_per_session()));
        self.max_datagram_bytes = Some(max_datagram_bytes.min(local.max_datagram_bytes()));
        Ok(self)
    }

    /// Effective per-session cap on open streams plus associations, once bound.
    pub fn max_streams(&self) -> Option<u32> {
        self.max_streams
    }

    /// Effective datagram size (zero without datagrams), once bound.
    pub fn max_datagram_bytes(&self) -> Option<u32> {
        self.max_datagram_bytes
    }
}

// ---------------------------------------------------------------------------------
// Limits

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LimitError {
    Zero(&'static str),
    AboveCeiling(&'static str),
    Inconsistent(&'static str),
}

impl fmt::Display for LimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Zero(n) => write!(f, "limit {n} must be non-zero"),
            Self::AboveCeiling(n) => write!(f, "limit {n} exceeds its hard ceiling"),
            Self::Inconsistent(n) => write!(f, "limit {n} conflicts with a related limit"),
        }
    }
}

impl std::error::Error for LimitError {}

/// Hard ceilings no configuration may exceed.
pub mod ceiling {
    use std::time::Duration;
    pub const CONTROL_FRAME_BYTES: u32 = 1 << 20;
    pub const STREAM_FRAME_BYTES: u32 = 16 << 20;
    pub const STREAMS: u32 = 65_536;
    pub const QUEUED_BYTES: u64 = 1 << 30;
    pub const DATAGRAM_BYTES: u32 = 65_535;
    pub const DATAGRAMS_PER_SECOND: u32 = 1_000_000;
    pub const DEADLINE: Duration = Duration::from_secs(24 * 60 * 60);
}

/// Raw limit values. Convert with [`Limits::new`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LimitsConfig {
    pub max_control_frame_bytes: u32,
    pub max_stream_frame_bytes: u32,
    pub max_concurrent_streams: u32,
    pub max_streams_per_session: u32,
    pub max_queued_bytes: u64,
    pub max_datagram_bytes: u32,
    pub max_datagrams_per_second: u32,
    pub idle_timeout: Duration,
    pub handshake_timeout: Duration,
    pub operation_timeout: Duration,
}

impl Default for LimitsConfig {
    /// Conservative defaults.
    fn default() -> Self {
        Self {
            max_control_frame_bytes: 16 * 1024,
            max_stream_frame_bytes: 64 * 1024,
            max_concurrent_streams: 1024,
            max_streams_per_session: 128,
            max_queued_bytes: 4 << 20,
            max_datagram_bytes: 1200,
            max_datagrams_per_second: 1000,
            idle_timeout: Duration::from_secs(60),
            handshake_timeout: Duration::from_secs(10),
            operation_timeout: Duration::from_secs(30),
        }
    }
}

/// Validated limits: every value non-zero, within its ceiling and mutually consistent.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Limits(LimitsConfig);

impl Limits {
    pub fn new(c: LimitsConfig) -> Result<Self, LimitError> {
        fn check(name: &'static str, v: u64, max: u64) -> Result<(), LimitError> {
            if v == 0 {
                Err(LimitError::Zero(name))
            } else if v > max {
                Err(LimitError::AboveCeiling(name))
            } else {
                Ok(())
            }
        }
        let secs = |d: Duration| d.as_nanos().min(u64::MAX as u128) as u64;
        let dl = secs(ceiling::DEADLINE);
        check(
            "max_control_frame_bytes",
            c.max_control_frame_bytes.into(),
            ceiling::CONTROL_FRAME_BYTES.into(),
        )?;
        check(
            "max_stream_frame_bytes",
            c.max_stream_frame_bytes.into(),
            ceiling::STREAM_FRAME_BYTES.into(),
        )?;
        check(
            "max_concurrent_streams",
            c.max_concurrent_streams.into(),
            ceiling::STREAMS.into(),
        )?;
        check(
            "max_streams_per_session",
            c.max_streams_per_session.into(),
            ceiling::STREAMS.into(),
        )?;
        check(
            "max_queued_bytes",
            c.max_queued_bytes,
            ceiling::QUEUED_BYTES,
        )?;
        check(
            "max_datagram_bytes",
            c.max_datagram_bytes.into(),
            ceiling::DATAGRAM_BYTES.into(),
        )?;
        check(
            "max_datagrams_per_second",
            c.max_datagrams_per_second.into(),
            ceiling::DATAGRAMS_PER_SECOND.into(),
        )?;
        check("idle_timeout", secs(c.idle_timeout), dl)?;
        check("handshake_timeout", secs(c.handshake_timeout), dl)?;
        check("operation_timeout", secs(c.operation_timeout), dl)?;
        if c.max_control_frame_bytes < MIN_CONTROL_FRAME_BYTES {
            return Err(LimitError::Inconsistent("max_control_frame_bytes"));
        }
        if c.max_streams_per_session > c.max_concurrent_streams {
            return Err(LimitError::Inconsistent("max_streams_per_session"));
        }
        if u64::from(c.max_stream_frame_bytes) > c.max_queued_bytes {
            return Err(LimitError::Inconsistent("max_stream_frame_bytes"));
        }
        Ok(Self(c))
    }

    pub fn max_control_frame_bytes(&self) -> u32 {
        self.0.max_control_frame_bytes
    }
    pub fn max_stream_frame_bytes(&self) -> u32 {
        self.0.max_stream_frame_bytes
    }
    pub fn max_concurrent_streams(&self) -> u32 {
        self.0.max_concurrent_streams
    }
    pub fn max_streams_per_session(&self) -> u32 {
        self.0.max_streams_per_session
    }
    pub fn max_queued_bytes(&self) -> u64 {
        self.0.max_queued_bytes
    }
    pub fn max_datagram_bytes(&self) -> u32 {
        self.0.max_datagram_bytes
    }
    pub fn max_datagrams_per_second(&self) -> u32 {
        self.0.max_datagrams_per_second
    }
    pub fn idle_timeout(&self) -> Duration {
        self.0.idle_timeout
    }
    pub fn handshake_timeout(&self) -> Duration {
        self.0.handshake_timeout
    }
    pub fn operation_timeout(&self) -> Duration {
        self.0.operation_timeout
    }
}

// ---------------------------------------------------------------------------------
// Messages

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CloseReason {
    Normal,
    Cancelled,
    Timeout,
    Revoked,
    Superseded,
    RouteGone,
    LimitExceeded,
    ProtocolError,
    Unavailable,
    Internal,
    /// The device proof (or, on the connector, the host admission) did not verify, or
    /// the presented key was malformed.
    AuthenticationFailed,
    /// No enrollment with that ID is held by the proven key. Unknown and foreign
    /// enrollments are deliberately identical.
    NotEnrolled,
    /// The proven key's enrollment awaits owner approval. Only the key's holder can
    /// learn this, as in A02.
    PendingApproval,
    /// The proven key's enrollment was never approved and its approval window passed.
    /// Terminal: the device must enroll again.
    ApprovalExpired,
}

impl CloseReason {
    pub const ALL: [Self; 14] = [
        Self::Normal,
        Self::Cancelled,
        Self::Timeout,
        Self::Revoked,
        Self::Superseded,
        Self::RouteGone,
        Self::LimitExceeded,
        Self::ProtocolError,
        Self::Unavailable,
        Self::Internal,
        Self::AuthenticationFailed,
        Self::NotEnrolled,
        Self::PendingApproval,
        Self::ApprovalExpired,
    ];

    fn code(self) -> u8 {
        Self::ALL.iter().position(|r| *r == self).unwrap_or(0) as u8 + 1
    }

    fn from_code(code: u8) -> Option<Self> {
        usize::from(code)
            .checked_sub(1)
            .and_then(|i| Self::ALL.get(i))
            .copied()
    }
}

/// Informational viewer address. Debug output is redacted.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Viewer(IpAddr);

impl Viewer {
    pub fn new(addr: IpAddr) -> Self {
        Self(addr)
    }
    pub fn get(&self) -> IpAddr {
        self.0
    }
}

impl fmt::Debug for Viewer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Viewer(<redacted>)")
    }
}

/// Fixed-size handshake bytes (nonce, key, enrollment, signature). Not secrets, but
/// never printed: `Debug` shows only the length.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Opaque<const N: usize>(pub [u8; N]);

/// Fixed-size heap-allocated handshake bytes (hybrid key or signature). Redacted in `Debug`.
#[derive(Clone, Eq, PartialEq)]
pub struct OpaqueBox<const N: usize>(pub Box<[u8; N]>);

impl<const N: usize> fmt::Debug for OpaqueBox<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OpaqueBox<{N}>(<redacted>)")
    }
}

impl<const N: usize> fmt::Debug for Opaque<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Opaque<{N}>(<redacted>)")
    }
}

/// The only destinations a stream can request. Protocol and address are one value, so
/// an HTTP stream with a port or a TCP stream with a hostname cannot be represented.
#[derive(Clone, Eq, PartialEq)]
pub enum OpenTarget {
    /// Exact lowercase hostname.
    Http {
        host: String,
    },
    Tcp {
        port: NonZeroU16,
    },
}

/// Debug redacts the hostname, which identifies a customer.
impl fmt::Debug for OpenTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http { host } => write!(f, "Http {{ host: <redacted len={}> }}", host.len()),
            Self::Tcp { port } => f.debug_struct("Tcp").field("port", port).finish(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamOpen {
    pub stream: StreamId,
    pub route: RouteId,
    pub target: OpenTarget,
    pub viewer: Option<Viewer>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Message {
    Hello {
        capabilities: Capabilities,
    },
    HelloAck {
        capabilities: Capabilities,
        max_streams: u32,
        /// Zero exactly when datagrams are not offered.
        max_datagram_bytes: u32,
    },
    Ping {
        nonce: u64,
    },
    Pong {
        nonce: u64,
    },
    StreamOpen(StreamOpen),
    StreamClose {
        stream: StreamId,
        reason: CloseReason,
    },
    AssociationOpen {
        association: AssociationId,
        route: RouteId,
        port: NonZeroU16,
    },
    AssociationClose {
        association: AssociationId,
        reason: CloseReason,
    },
    Close {
        reason: CloseReason,
    },
    /// Host to connector: the session ID the channel binding is derived for and a fresh
    /// random nonce the device must sign within `expires_in_ms`.
    Challenge {
        session: SessionId,
        nonce: Opaque<32>,
        expires_in_ms: u32,
    },
    /// Connector to host: the device proof over the challenge transcript, plus the
    /// connector's own per-session limits (zero datagram bytes without datagrams).
    Authenticate {
        enrollment: Opaque<16>,
        device_key: OpaqueBox<{ crate::identity::PUBLIC_KEY_LEN }>,
        max_streams: u32,
        max_datagram_bytes: u32,
        signature: OpaqueBox<{ crate::identity::SIGNATURE_LEN }>,
    },
    /// Host to connector: the host-signed, single-use admission for this connection.
    Admission {
        session: SessionId,
        generation: Generation,
        expires_in_ms: u32,
        signature: OpaqueBox<{ crate::identity::SIGNATURE_LEN }>,
    },
}

// ---------------------------------------------------------------------------------
// Errors

/// Static, value-free descriptions only; never contains peer input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameError {
    Truncated,
    UnsupportedVersion(u8),
    UnknownKind(u8),
    TooLarge { declared: u32, max: u32 },
    MalformedField,
    DuplicateField(u8),
    UnknownMandatoryField(u8),
    UnexpectedField(u8),
    MissingField(u8),
    InvalidValue(u8),
    InvalidCombination,
    Capability(CapabilityError),
    Io(std::io::ErrorKind),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated frame"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported wire version {v}"),
            Self::UnknownKind(k) => write!(f, "unknown message kind {k}"),
            Self::TooLarge { declared, max } => {
                write!(f, "declared length {declared} exceeds cap {max}")
            }
            Self::MalformedField => f.write_str("malformed field"),
            Self::DuplicateField(t) => write!(f, "duplicate field {t:#04x}"),
            Self::UnknownMandatoryField(t) => write!(f, "unknown mandatory field {t:#04x}"),
            Self::UnexpectedField(t) => write!(f, "field {t:#04x} not allowed here"),
            Self::MissingField(t) => write!(f, "missing field {t:#04x}"),
            Self::InvalidValue(t) => write!(f, "invalid value for field {t:#04x}"),
            Self::InvalidCombination => f.write_str("invalid protocol and address combination"),
            Self::Capability(e) => write!(f, "capability error: {e}"),
            Self::Io(k) => write!(f, "read failed: {k}"),
        }
    }
}

impl std::error::Error for FrameError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmitError {
    /// Handshake messages are only valid before a context exists.
    UnexpectedMessage,
    /// The peer sent Close; nothing further is admitted.
    Closed,
    UnknownRoute,
    /// Message target differs from the endpoint the route lease grants.
    EndpointMismatch,
    DuplicateId,
    UnknownStream,
    UnknownAssociation,
    StreamLimit,
    UdpUnavailable,
    DuplicateRoute,
}

impl fmt::Display for AdmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnexpectedMessage => "message not valid in an established session",
            Self::Closed => "session closed",
            Self::UnknownRoute => "no lease for route",
            Self::EndpointMismatch => "target does not match leased endpoint",
            Self::DuplicateId => "identifier already used in this session",
            Self::UnknownStream => "unknown stream",
            Self::UnknownAssociation => "unknown association",
            Self::StreamLimit => "per-session stream limit reached",
            Self::UdpUnavailable => "UDP unavailable without negotiated datagrams",
            Self::DuplicateRoute => "duplicate route lease",
        })
    }
}

impl std::error::Error for AdmitError {}

// ---------------------------------------------------------------------------------
// Codec

mod tag {
    pub const TRANSPORT: u8 = 0x01;
    pub const DATAGRAMS: u8 = 0x02;
    pub const STREAM: u8 = 0x03;
    pub const ROUTE: u8 = 0x04;
    pub const PROTOCOL: u8 = 0x05;
    pub const HOST: u8 = 0x06;
    pub const PORT: u8 = 0x07;
    pub const ASSOCIATION: u8 = 0x09;
    pub const REASON: u8 = 0x0A;
    pub const NONCE: u8 = 0x0B;
    pub const MAX_STREAMS: u8 = 0x0C;
    pub const MAX_DATAGRAM: u8 = 0x0D;
    pub const SESSION: u8 = 0x0E;
    pub const GENERATION: u8 = 0x0F;
    pub const CHALLENGE: u8 = 0x10;
    pub const ENROLLMENT: u8 = 0x11;
    pub const DEVICE_KEY: u8 = 0x12;
    pub const SIGNATURE: u8 = 0x13;
    pub const EXPIRES: u8 = 0x14;
    /// Optional: unknown receivers would skip it.
    pub const VIEWER: u8 = 0x81;
    pub const OPTIONAL: u8 = 0x80;
    pub const KNOWN: [u8; 20] = [
        TRANSPORT,
        DATAGRAMS,
        STREAM,
        ROUTE,
        PROTOCOL,
        HOST,
        PORT,
        ASSOCIATION,
        REASON,
        NONCE,
        MAX_STREAMS,
        MAX_DATAGRAM,
        SESSION,
        GENERATION,
        CHALLENGE,
        ENROLLMENT,
        DEVICE_KEY,
        SIGNATURE,
        EXPIRES,
        VIEWER,
    ];
}

mod kind {
    pub const HELLO: u8 = 1;
    pub const HELLO_ACK: u8 = 2;
    pub const PING: u8 = 3;
    pub const PONG: u8 = 4;
    pub const STREAM_OPEN: u8 = 5;
    pub const STREAM_CLOSE: u8 = 6;
    pub const ASSOCIATION_OPEN: u8 = 7;
    pub const ASSOCIATION_CLOSE: u8 = 8;
    pub const CLOSE: u8 = 9;
    pub const CHALLENGE: u8 = 10;
    pub const AUTHENTICATE: u8 = 11;
    pub const ADMISSION: u8 = 12;
}

const PROTO_HTTP: u8 = 1;
const PROTO_TCP: u8 = 2;
const PROTO_UDP: u8 = 3;

/// Validated frame header. Obtained before any payload storage exists.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    pub kind: u8,
    pub len: u32,
}

fn known_kind(k: u8) -> bool {
    (kind::HELLO..=kind::ADMISSION).contains(&k)
}

/// Check version, kind and the declared length against the cap. This is the only place
/// the length cap is enforced for received frames, and it runs before any allocation.
pub fn parse_header(bytes: &[u8], limits: &Limits) -> Result<Header, FrameError> {
    if bytes.len() < HEADER_LEN {
        return Err(FrameError::Truncated);
    }
    if bytes[0] != WIRE_VERSION {
        return Err(FrameError::UnsupportedVersion(bytes[0]));
    }
    if !known_kind(bytes[1]) {
        return Err(FrameError::UnknownKind(bytes[1]));
    }
    let declared = u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
    let max = payload_cap(bytes[1], limits);
    if declared > max {
        return Err(FrameError::TooLarge { declared, max });
    }
    Ok(Header {
        kind: bytes[1],
        len: declared,
    })
}

/// Decode one frame from a buffer, returning the message and bytes consumed. The payload
/// is borrowed, never copied, so no length-driven allocation happens.
pub fn decode_frame(buf: &[u8], limits: &Limits) -> Result<(Message, usize), FrameError> {
    let header = parse_header(buf, limits)?;
    let end = HEADER_LEN + header.len as usize;
    let payload = buf.get(HEADER_LEN..end).ok_or(FrameError::Truncated)?;
    Ok((decode_payload(header.kind, payload, limits)?, end))
}

/// Read one frame. Payload storage is allocated only after the header passed the caps.
pub fn read_frame<R: Read>(reader: &mut R, limits: &Limits) -> Result<Message, FrameError> {
    let mut head = [0u8; HEADER_LEN];
    read_exact(reader, &mut head)?;
    let header = parse_header(&head, limits)?;
    let mut payload = vec![0u8; header.len as usize];
    read_exact(reader, &mut payload)?;
    decode_payload(header.kind, &payload, limits)
}

fn read_exact<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), FrameError> {
    reader.read_exact(buf).map_err(|e| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => FrameError::Truncated,
        k => FrameError::Io(k),
    })
}

struct Fields<'a> {
    slots: [Option<&'a [u8]>; tag::KNOWN.len()],
}

impl<'a> Fields<'a> {
    fn parse(mut payload: &'a [u8]) -> Result<Self, FrameError> {
        let mut slots = [None; tag::KNOWN.len()];
        while !payload.is_empty() {
            let [t, l0, l1, rest @ ..] = payload else {
                return Err(FrameError::MalformedField);
            };
            let len = usize::from(u16::from_be_bytes([*l0, *l1]));
            let value = rest.get(..len).ok_or(FrameError::MalformedField)?;
            payload = &rest[len..];
            match tag::KNOWN.iter().position(|k| k == t) {
                Some(i) if slots[i].is_some() => return Err(FrameError::DuplicateField(*t)),
                Some(i) => slots[i] = Some(value),
                None if t & tag::OPTIONAL == 0 => {
                    return Err(FrameError::UnknownMandatoryField(*t));
                }
                None => {}
            }
        }
        Ok(Self { slots })
    }

    /// Reject any present field outside `allowed`.
    fn allow(&self, allowed: &[u8]) -> Result<(), FrameError> {
        for (i, slot) in self.slots.iter().enumerate() {
            if slot.is_some() && !allowed.contains(&tag::KNOWN[i]) {
                return Err(FrameError::UnexpectedField(tag::KNOWN[i]));
            }
        }
        Ok(())
    }

    fn get(&self, t: u8) -> Option<&'a [u8]> {
        tag::KNOWN
            .iter()
            .position(|k| *k == t)
            .and_then(|i| self.slots[i])
    }

    fn req(&self, t: u8) -> Result<&'a [u8], FrameError> {
        self.get(t).ok_or(FrameError::MissingField(t))
    }

    fn u64(&self, t: u8) -> Result<u64, FrameError> {
        let b: [u8; 8] = self
            .req(t)?
            .try_into()
            .map_err(|_| FrameError::InvalidValue(t))?;
        Ok(u64::from_be_bytes(b))
    }

    fn u32(&self, t: u8) -> Result<u32, FrameError> {
        let b: [u8; 4] = self
            .req(t)?
            .try_into()
            .map_err(|_| FrameError::InvalidValue(t))?;
        Ok(u32::from_be_bytes(b))
    }

    fn u8(&self, t: u8) -> Result<u8, FrameError> {
        match self.req(t)? {
            [b] => Ok(*b),
            _ => Err(FrameError::InvalidValue(t)),
        }
    }

    fn port(&self, t: u8) -> Result<NonZeroU16, FrameError> {
        let b: [u8; 2] = self
            .req(t)?
            .try_into()
            .map_err(|_| FrameError::InvalidValue(t))?;
        NonZeroU16::new(u16::from_be_bytes(b)).ok_or(FrameError::InvalidValue(t))
    }

    fn bytes<const N: usize>(&self, t: u8) -> Result<[u8; N], FrameError> {
        self.req(t)?
            .try_into()
            .map_err(|_| FrameError::InvalidValue(t))
    }

    fn boxed_bytes<const N: usize>(&self, t: u8) -> Result<Box<[u8; N]>, FrameError> {
        let slice = self.req(t)?;
        if slice.len() != N {
            return Err(FrameError::InvalidValue(t));
        }
        let mut out = vec![0u8; N];
        out.copy_from_slice(slice);
        out.into_boxed_slice()
            .try_into()
            .map_err(|_| FrameError::InvalidValue(t))
    }

    fn id<T>(&self, t: u8, make: fn(u64) -> Result<T, IdError>) -> Result<T, FrameError> {
        make(self.u64(t)?).map_err(|_| FrameError::InvalidValue(t))
    }

    fn reason(&self) -> Result<CloseReason, FrameError> {
        CloseReason::from_code(self.u8(tag::REASON)?).ok_or(FrameError::InvalidValue(tag::REASON))
    }

    fn capabilities(&self) -> Result<Capabilities, FrameError> {
        let transport = Transport::from_code(self.u8(tag::TRANSPORT)?)
            .ok_or(FrameError::InvalidValue(tag::TRANSPORT))?;
        let datagrams = match self.u8(tag::DATAGRAMS)? {
            0 => false,
            1 => true,
            _ => return Err(FrameError::InvalidValue(tag::DATAGRAMS)),
        };
        Capabilities::new(transport, datagrams).map_err(FrameError::Capability)
    }
}

fn valid_host(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

/// Decode a payload whose header already passed [`parse_header`]. Re-checks the cap so a
/// caller that skipped the header cannot bypass it.
pub fn decode_payload(kind: u8, payload: &[u8], limits: &Limits) -> Result<Message, FrameError> {
    let cap = payload_cap(kind, limits);
    if payload.len() > cap as usize {
        return Err(FrameError::TooLarge {
            declared: payload.len().min(u32::MAX as usize) as u32,
            max: cap,
        });
    }
    let message = decode_fields(kind, payload)?;
    message.validate(limits)?;
    Ok(message)
}

impl Message {
    /// Semantic validity shared by encode and decode, so neither accepts what the other
    /// would reject.
    pub fn validate(&self, limits: &Limits) -> Result<(), FrameError> {
        match self {
            Message::HelloAck {
                capabilities,
                max_streams,
                max_datagram_bytes,
            } => {
                if *max_streams == 0 || *max_streams > limits.max_streams_per_session() {
                    return Err(FrameError::InvalidValue(tag::MAX_STREAMS));
                }
                if (*max_datagram_bytes > 0) != capabilities.datagrams()
                    || *max_datagram_bytes > limits.max_datagram_bytes()
                {
                    return Err(FrameError::InvalidValue(tag::MAX_DATAGRAM));
                }
                Ok(())
            }
            Message::StreamOpen(StreamOpen {
                target: OpenTarget::Http { host },
                ..
            }) if !valid_host(host) => Err(FrameError::InvalidValue(tag::HOST)),
            Message::Challenge { expires_in_ms, .. } | Message::Admission { expires_in_ms, .. }
                if !(1..=MAX_PROOF_WINDOW_MS).contains(expires_in_ms) =>
            {
                Err(FrameError::InvalidValue(tag::EXPIRES))
            }
            Message::Authenticate {
                max_streams,
                max_datagram_bytes,
                ..
            } => {
                if *max_streams == 0 || *max_streams > ceiling::STREAMS {
                    return Err(FrameError::InvalidValue(tag::MAX_STREAMS));
                }
                if *max_datagram_bytes > ceiling::DATAGRAM_BYTES {
                    return Err(FrameError::InvalidValue(tag::MAX_DATAGRAM));
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

fn decode_fields(kind: u8, payload: &[u8]) -> Result<Message, FrameError> {
    use tag::*;
    let f = Fields::parse(payload)?;
    match kind {
        kind::HELLO => {
            f.allow(&[TRANSPORT, DATAGRAMS])?;
            Ok(Message::Hello {
                capabilities: f.capabilities()?,
            })
        }
        kind::HELLO_ACK => {
            f.allow(&[TRANSPORT, DATAGRAMS, MAX_STREAMS, MAX_DATAGRAM])?;
            let capabilities = f.capabilities()?;
            let max_streams = f.u32(MAX_STREAMS)?;
            let max_datagram_bytes = f.u32(MAX_DATAGRAM)?;
            Ok(Message::HelloAck {
                capabilities,
                max_streams,
                max_datagram_bytes,
            })
        }
        kind::PING => {
            f.allow(&[NONCE])?;
            Ok(Message::Ping {
                nonce: f.u64(NONCE)?,
            })
        }
        kind::PONG => {
            f.allow(&[NONCE])?;
            Ok(Message::Pong {
                nonce: f.u64(NONCE)?,
            })
        }
        kind::STREAM_OPEN => {
            f.allow(&[STREAM, ROUTE, PROTOCOL, HOST, PORT, VIEWER])?;
            let stream = f.id(STREAM, StreamId::new)?;
            let route = f.id(ROUTE, RouteId::new)?;
            let target = match f.u8(PROTOCOL)? {
                PROTO_HTTP => {
                    if f.get(PORT).is_some() {
                        return Err(FrameError::InvalidCombination);
                    }
                    let host = std::str::from_utf8(f.req(HOST)?)
                        .map_err(|_| FrameError::InvalidValue(HOST))?;
                    if !valid_host(host) {
                        return Err(FrameError::InvalidValue(HOST));
                    }
                    OpenTarget::Http {
                        host: host.to_owned(),
                    }
                }
                PROTO_TCP => {
                    if f.get(HOST).is_some() {
                        return Err(FrameError::InvalidCombination);
                    }
                    OpenTarget::Tcp {
                        port: f.port(PORT)?,
                    }
                }
                // UDP never uses a stream; it is an association over datagrams.
                PROTO_UDP => return Err(FrameError::InvalidCombination),
                _ => return Err(FrameError::InvalidValue(PROTOCOL)),
            };
            let viewer = match f.get(VIEWER) {
                None => None,
                Some(b) => Some(Viewer::new(match b.len() {
                    4 => IpAddr::from(
                        <[u8; 4]>::try_from(b).map_err(|_| FrameError::MalformedField)?,
                    ),
                    16 => IpAddr::from(
                        <[u8; 16]>::try_from(b).map_err(|_| FrameError::MalformedField)?,
                    ),
                    _ => return Err(FrameError::InvalidValue(VIEWER)),
                })),
            };
            Ok(Message::StreamOpen(StreamOpen {
                stream,
                route,
                target,
                viewer,
            }))
        }
        kind::STREAM_CLOSE => {
            f.allow(&[STREAM, REASON])?;
            Ok(Message::StreamClose {
                stream: f.id(STREAM, StreamId::new)?,
                reason: f.reason()?,
            })
        }
        kind::ASSOCIATION_OPEN => {
            f.allow(&[ASSOCIATION, ROUTE, PORT])?;
            Ok(Message::AssociationOpen {
                association: f.id(ASSOCIATION, AssociationId::new)?,
                route: f.id(ROUTE, RouteId::new)?,
                port: f.port(PORT)?,
            })
        }
        kind::ASSOCIATION_CLOSE => {
            f.allow(&[ASSOCIATION, REASON])?;
            Ok(Message::AssociationClose {
                association: f.id(ASSOCIATION, AssociationId::new)?,
                reason: f.reason()?,
            })
        }
        kind::CLOSE => {
            f.allow(&[REASON])?;
            Ok(Message::Close {
                reason: f.reason()?,
            })
        }
        kind::CHALLENGE => {
            f.allow(&[SESSION, CHALLENGE, EXPIRES])?;
            Ok(Message::Challenge {
                session: SessionId::new(f.bytes(SESSION)?)
                    .map_err(|_| FrameError::InvalidValue(SESSION))?,
                nonce: Opaque(f.bytes(CHALLENGE)?),
                expires_in_ms: f.u32(EXPIRES)?,
            })
        }
        kind::AUTHENTICATE => {
            f.allow(&[ENROLLMENT, DEVICE_KEY, MAX_STREAMS, MAX_DATAGRAM, SIGNATURE])?;
            Ok(Message::Authenticate {
                enrollment: Opaque(f.bytes(ENROLLMENT)?),
                device_key: OpaqueBox(f.boxed_bytes(DEVICE_KEY)?),
                max_streams: f.u32(MAX_STREAMS)?,
                max_datagram_bytes: f.u32(MAX_DATAGRAM)?,
                signature: OpaqueBox(f.boxed_bytes(SIGNATURE)?),
            })
        }
        kind::ADMISSION => {
            f.allow(&[SESSION, GENERATION, EXPIRES, SIGNATURE])?;
            Ok(Message::Admission {
                session: SessionId::new(f.bytes(SESSION)?)
                    .map_err(|_| FrameError::InvalidValue(SESSION))?,
                generation: f.id(GENERATION, Generation::new)?,
                expires_in_ms: f.u32(EXPIRES)?,
                signature: OpaqueBox(f.boxed_bytes(SIGNATURE)?),
            })
        }
        other => Err(FrameError::UnknownKind(other)),
    }
}

fn put(buf: &mut Vec<u8>, t: u8, value: &[u8]) -> Result<(), FrameError> {
    let len = u16::try_from(value.len()).map_err(|_| FrameError::InvalidValue(t))?;
    buf.push(t);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(value);
    Ok(())
}

fn put_capabilities(buf: &mut Vec<u8>, c: &Capabilities) -> Result<(), FrameError> {
    put(buf, tag::TRANSPORT, &[c.transport().code()])?;
    put(buf, tag::DATAGRAMS, &[u8::from(c.datagrams())])
}

/// Encode a message into one frame, enforcing the same validity and caps a receiver does.
pub fn encode_frame(message: &Message, limits: &Limits) -> Result<Vec<u8>, FrameError> {
    use tag::*;
    message.validate(limits)?;
    let mut p = Vec::new();
    let kind = match message {
        Message::Hello { capabilities } => {
            put_capabilities(&mut p, capabilities)?;
            kind::HELLO
        }
        Message::HelloAck {
            capabilities,
            max_streams,
            max_datagram_bytes,
        } => {
            put_capabilities(&mut p, capabilities)?;
            put(&mut p, MAX_STREAMS, &max_streams.to_be_bytes())?;
            put(&mut p, MAX_DATAGRAM, &max_datagram_bytes.to_be_bytes())?;
            kind::HELLO_ACK
        }
        Message::Ping { nonce } => {
            put(&mut p, NONCE, &nonce.to_be_bytes())?;
            kind::PING
        }
        Message::Pong { nonce } => {
            put(&mut p, NONCE, &nonce.to_be_bytes())?;
            kind::PONG
        }
        Message::StreamOpen(open) => {
            put(&mut p, STREAM, &open.stream.get().to_be_bytes())?;
            put(&mut p, ROUTE, &open.route.get().to_be_bytes())?;
            match &open.target {
                OpenTarget::Http { host } => {
                    put(&mut p, PROTOCOL, &[PROTO_HTTP])?;
                    put(&mut p, HOST, host.as_bytes())?;
                }
                OpenTarget::Tcp { port } => {
                    put(&mut p, PROTOCOL, &[PROTO_TCP])?;
                    put(&mut p, PORT, &port.get().to_be_bytes())?;
                }
            }
            match open.viewer.map(|v| v.get()) {
                None => {}
                Some(IpAddr::V4(a)) => put(&mut p, VIEWER, &a.octets())?,
                Some(IpAddr::V6(a)) => put(&mut p, VIEWER, &a.octets())?,
            }
            kind::STREAM_OPEN
        }
        Message::StreamClose { stream, reason } => {
            put(&mut p, STREAM, &stream.get().to_be_bytes())?;
            put(&mut p, REASON, &[reason.code()])?;
            kind::STREAM_CLOSE
        }
        Message::AssociationOpen {
            association,
            route,
            port,
        } => {
            put(&mut p, ASSOCIATION, &association.get().to_be_bytes())?;
            put(&mut p, ROUTE, &route.get().to_be_bytes())?;
            put(&mut p, PORT, &port.get().to_be_bytes())?;
            kind::ASSOCIATION_OPEN
        }
        Message::AssociationClose {
            association,
            reason,
        } => {
            put(&mut p, ASSOCIATION, &association.get().to_be_bytes())?;
            put(&mut p, REASON, &[reason.code()])?;
            kind::ASSOCIATION_CLOSE
        }
        Message::Close { reason } => {
            put(&mut p, REASON, &[reason.code()])?;
            kind::CLOSE
        }
        Message::Challenge {
            session,
            nonce,
            expires_in_ms,
        } => {
            put(&mut p, SESSION, session.as_bytes())?;
            put(&mut p, CHALLENGE, &nonce.0)?;
            put(&mut p, EXPIRES, &expires_in_ms.to_be_bytes())?;
            kind::CHALLENGE
        }
        Message::Authenticate {
            enrollment,
            device_key,
            max_streams,
            max_datagram_bytes,
            signature,
        } => {
            put(&mut p, ENROLLMENT, &enrollment.0)?;
            put(&mut p, DEVICE_KEY, device_key.0.as_slice())?;
            put(&mut p, MAX_STREAMS, &max_streams.to_be_bytes())?;
            put(&mut p, MAX_DATAGRAM, &max_datagram_bytes.to_be_bytes())?;
            put(&mut p, SIGNATURE, signature.0.as_slice())?;
            kind::AUTHENTICATE
        }
        Message::Admission {
            session,
            generation,
            expires_in_ms,
            signature,
        } => {
            put(&mut p, SESSION, session.as_bytes())?;
            put(&mut p, GENERATION, &generation.get().to_be_bytes())?;
            put(&mut p, EXPIRES, &expires_in_ms.to_be_bytes())?;
            put(&mut p, SIGNATURE, signature.0.as_slice())?;
            kind::ADMISSION
        }
    };
    let cap = payload_cap(kind, limits);
    let declared = u32::try_from(p.len()).unwrap_or(u32::MAX);
    if declared > cap {
        return Err(FrameError::TooLarge { declared, max: cap });
    }
    let mut frame = Vec::with_capacity(HEADER_LEN + p.len());
    frame.push(WIRE_VERSION);
    frame.push(kind);
    frame.extend_from_slice(&declared.to_be_bytes());
    frame.extend_from_slice(&p);
    Ok(frame)
}

// ---------------------------------------------------------------------------------
// Session binding

/// Synthetic stand-in for an A06 lease: authorizes one route to one public endpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteLease {
    pub route: RouteId,
    pub public: Endpoint,
    pub revision: u64,
}

/// Where a message was admitted to. Dispatch is by immutable route, its revision and the
/// session generation, never by anything the peer wrote.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Dispatch {
    pub generation: Generation,
    pub route: RouteId,
    pub revision: u64,
}

/// Per-session admission state bound from A05 (session, generation, negotiation) and
/// A06 (leases). Owned by the session actor; not shared.
#[derive(Debug)]
pub struct SessionContext {
    session: SessionId,
    generation: Generation,
    negotiated: Negotiated,
    limits: Limits,
    leases: Vec<RouteLease>,
    streams: BTreeSet<StreamId>,
    last_stream: Option<StreamId>,
    associations: BTreeSet<AssociationId>,
    last_association: Option<AssociationId>,
    closed: bool,
}

impl SessionContext {
    pub fn new(
        session: SessionId,
        generation: Generation,
        negotiated: Negotiated,
        limits: Limits,
        leases: Vec<RouteLease>,
    ) -> Result<Self, AdmitError> {
        for (i, a) in leases.iter().enumerate() {
            if leases[..i]
                .iter()
                .any(|b| b.route == a.route || b.public == a.public)
            {
                return Err(AdmitError::DuplicateRoute);
            }
        }
        Ok(Self {
            session,
            generation,
            negotiated,
            limits,
            leases,
            streams: BTreeSet::new(),
            last_stream: None,
            associations: BTreeSet::new(),
            last_association: None,
            closed: false,
        })
    }

    pub fn session(&self) -> SessionId {
        self.session
    }

    pub fn generation(&self) -> Generation {
        self.generation
    }

    pub fn open_count(&self) -> usize {
        self.streams.len() + self.associations.len()
    }

    fn lease(&self, route: RouteId, public: &Endpoint) -> Result<Dispatch, AdmitError> {
        let lease = self
            .leases
            .iter()
            .find(|l| l.route == route)
            .ok_or(AdmitError::UnknownRoute)?;
        if &lease.public != public {
            return Err(AdmitError::EndpointMismatch);
        }
        Ok(Dispatch {
            generation: self.generation,
            route,
            revision: lease.revision,
        })
    }

    /// Streams and associations share one per-session cap: the smaller of the local
    /// `max_streams_per_session` and the value bound by [`Negotiated::with_ack`]. The
    /// host-wide `max_concurrent_streams` is enforced by the transport (R02/R03).
    fn open_cap(&self) -> usize {
        let local = self.limits.max_streams_per_session();
        self.negotiated
            .max_streams()
            .map_or(local, |n| n.min(local)) as usize
    }

    /// Admit a decoded peer message. Identifiers must be strictly increasing, so a closed
    /// identifier can never be reused within a session. After the peer's Close nothing
    /// is admitted.
    pub fn admit(&mut self, message: &Message) -> Result<Option<Dispatch>, AdmitError> {
        if self.closed {
            return Err(AdmitError::Closed);
        }
        match message {
            Message::Hello { .. }
            | Message::HelloAck { .. }
            | Message::Challenge { .. }
            | Message::Authenticate { .. }
            | Message::Admission { .. } => Err(AdmitError::UnexpectedMessage),
            Message::Ping { .. } | Message::Pong { .. } => Ok(None),
            Message::Close { .. } => {
                self.closed = true;
                Ok(None)
            }
            Message::StreamOpen(open) => {
                let public = match &open.target {
                    OpenTarget::Http { host } => Endpoint::Http(host.clone()),
                    OpenTarget::Tcp { port } => Endpoint::Tcp(*port),
                };
                let dispatch = self.lease(open.route, &public)?;
                if self.last_stream.is_some_and(|last| open.stream <= last) {
                    return Err(AdmitError::DuplicateId);
                }
                if self.open_count() >= self.open_cap() {
                    return Err(AdmitError::StreamLimit);
                }
                self.last_stream = Some(open.stream);
                self.streams.insert(open.stream);
                Ok(Some(dispatch))
            }
            Message::StreamClose { stream, .. } => {
                if self.streams.remove(stream) {
                    Ok(None)
                } else {
                    Err(AdmitError::UnknownStream)
                }
            }
            Message::AssociationOpen {
                association,
                route,
                port,
            } => {
                if !self.negotiated.udp_available() {
                    return Err(AdmitError::UdpUnavailable);
                }
                let dispatch = self.lease(*route, &Endpoint::Udp(*port))?;
                if self
                    .last_association
                    .is_some_and(|last| *association <= last)
                {
                    return Err(AdmitError::DuplicateId);
                }
                if self.open_count() >= self.open_cap() {
                    return Err(AdmitError::StreamLimit);
                }
                self.last_association = Some(*association);
                self.associations.insert(*association);
                Ok(Some(dispatch))
            }
            Message::AssociationClose { association, .. } => {
                if self.associations.remove(association) {
                    Ok(None)
                } else {
                    Err(AdmitError::UnknownAssociation)
                }
            }
        }
    }
}
