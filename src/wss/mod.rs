//! WSS reliable transport fallback (work item R03).
//!
//! **Internal and unpublished**, like the R01 wire revision it carries. Nothing here
//! implies a Bunny endpoint, CDN route or public listener exists.
//!
//! WSS is a reliable-stream fallback for HTTP and TCP routes only. It implements the
//! same [`ReliableSession`](crate::stream::ReliableSession) interface as R02 and reuses
//! R02's admission types ([`AdmittedSession`], [`CurrentGeneration`], [`CancelToken`],
//! [`ChannelBinding`], [`StreamBudget`]) unchanged. UDP is excluded: [`capabilities`]
//! never offers datagrams, and R01 refuses a WSS capability that does.
//!
//! # Layering
//!
//! Outer TLS 1.3 carries one HTTP/1.1 WebSocket upgrade. A second TLS 1.3 session,
//! authenticated with the host's QUIC trust root, runs inside the WebSocket byte stream;
//! Yamux carries only that protected stream. Each Yamux stream carries a three byte
//! chunk framing (see below). Nothing but binary messages is
//! accepted: a text frame, an oversized message or any other protocol violation closes
//! the session with `CloseReason::ProtocolError`.
//!
//! # Upgrade
//!
//! The listener is configured with its exact [`ManagementAuthority`]. An upgrade is
//! accepted only for `GET` [`PATH`] with exactly one `Host` header equal to that
//! authority (ASCII case-insensitive, no other forms), no `Origin` header (a browser
//! never opens this channel), and the versioned subprotocol [`SUBPROTOCOL`] offered. The
//! response selects exactly that subprotocol; the client rejects a response that does
//! not. R01 defines no subprotocol identifier, so this module owns the constant; a
//! framing change must publish a new one. The HTTP head is bounded
//! (`MAX_HANDSHAKE_BYTES`). A further 64 KiB covers framed input while the inner TLS
//! handshake runs, including control traffic. All phases share
//! `Limits::handshake_timeout`.
//!
//! # Lifecycle
//!
//! Mirrors R02. A [`PendingConnection`] holds one of the listener's
//! `max_pending_handshakes` slots from accept until bind or drop. Before bind exactly
//! one stream, the control stream ([`PendingConnection::control`]), exists; every other
//! peer stream is reset and counted. A05 supplies an [`AdmittedSession`] with
//! `Transport::Wss`, whose `channel_binding` comes from
//! [`PendingConnection::channel_binding`]. That value is SHA-256 over a label, the inner
//! TLS 1.3 exporter output of this connection and the session id, so an admission earned on
//! one connection or session cannot be bound to another. **The server must bind before
//! it tells the client that admission succeeded**: a peer stream that arrives before the
//! local bind is refused, not queued.
//!
//! After bind: a watcher closes the session with `Superseded` as soon as its generation
//! is no longer current, `accept` checks the generation itself, a [`CancelToken`]
//! closes the session, and the idle deadline closes it with `Timeout` when nothing,
//! not even a pong, arrives for `Limits::idle_timeout` (a ping goes out every third of
//! it). The close reason travels in the WebSocket close code (`4000 + code`).
//!
//! # Limits and what the library enforces
//!
//! Yamux fixes each stream's initial receive window at 256 KiB, but enforces a
//! **connection-wide ceiling on the sum of all receive windows** and a stream count.
//! Both come from `Limits::max_queued_bytes`, so unread inbound data can never exceed
//! it. The initial credit cannot be lowered, so the queue cap also bounds the stream
//! count: `max_queued_bytes / 256 KiB - 2` streams (one is the control stream, one is
//! headroom so a peer that races a slot release is refused instead of killing the
//! connection). At the default 4 MiB cap that is 14 data streams. [`effective_stream_cap`]
//! is that number combined with `max_streams_per_session`; **A05 must advertise it in
//! `HelloAck` for WSS** and it is an error to configure less than 768 KiB. Unsent data
//! is bounded by the peer's windows, one chunk per stream and 32 KiB per WebSocket
//! message. Writers pend instead of buffering. One stream with an unread or stalled
//! peer exhausts only its own window; the others keep flowing.
//!
//! # Stream semantics (in-band framing)
//!
//! Yamux alone cannot meet [`crate::stream`]: a reset looks like a clean end of stream
//! to the reader and carries no reason. Each stream therefore speaks `tag(1) |
//! field(2, big endian)` frames: DATA (field is the payload length, at most
//! `MAX_CHUNK`), END (graceful finish, sent before the Yamux half close) and RESET
//! (field is the `CloseReason` code). A stream that ends without END is a reset with
//! `Cancelled` (or a session close). A reset's reason reaches the reader only after it
//! has consumed the data that preceded it, and a writer that has not read it sees
//! `Reset(Cancelled)`.
//!
//! # Fallback selection
//!
//! [`select_after_quic`] is the pure rule: WSS only when QUIC failed because the
//! transport is unavailable *and* the identity is valid; authentication, certificate,
//! policy and protocol failures stop. Nothing here replays a stream open after a
//! session is lost.
//!
//! # Not covered here
//!
//! The standalone listener binds only to loopback. The management adapter accepts
//! upgrades behind CDN TLS termination. No datagrams, compression, resumption, or unidirectional
//! streams. No `Debug` or error output includes certificates, keys, peer addresses, host
//! names or the channel binding.

mod conn;
mod endpoint;
mod host_adapter;
mod io;
mod select;
mod stream;
mod tls;

pub use conn::{PendingConnection, WssSession};
pub use endpoint::{WssConnector, WssListener};
pub(crate) use host_adapter::{Upgrade, UpgradeAcceptor};
pub use select::{
    FailureClass, Identity, Selection, classify_quic, classify_stream, classify_wss,
    select_after_quic, select_after_quic_handshake,
};
pub use stream::WssStream;
pub use tls::{ServerTls, TrustRoot};

use crate::quic::{reason_code, reason_from_code};
use crate::transport::{AdmitError, Capabilities, CloseReason, Limits, Transport};
use std::fmt;

/// WebSocket subprotocol of wire revision 1 over WSS (RFC 6455 token).
pub const SUBPROTOCOL: &str = "carrothole.v1";

/// The only request target a management upgrade may use.
pub const PATH: &str = "/carrothole/v1/connect";

/// Largest WebSocket message this transport sends or accepts, enforced by the library.
pub const MAX_MESSAGE_BYTES: usize = 32 * 1024;

/// Bytes of an HTTP upgrade head accepted before it is complete.
pub(crate) const MAX_HANDSHAKE_BYTES: usize = 16 * 1024;

/// Yamux fixes every stream's initial receive credit at this many bytes.
const YAMUX_CREDIT: u64 = yamux::DEFAULT_CREDIT as u64;

/// What WSS offers in capability negotiation: reliable streams, never datagrams.
pub fn capabilities() -> Capabilities {
    match Capabilities::new(Transport::Wss, false) {
        Ok(capabilities) => capabilities,
        // Datagrams are refused only when requested; none is requested here.
        Err(_) => unreachable!("WSS without datagrams is always valid"),
    }
}

/// Stream budget derived from the limits; see the module documentation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Plan {
    /// Data streams per session (both directions) this transport carries.
    pub(crate) streams: u32,
    /// Yamux stream count: data streams, the control stream and one refusal slot.
    pub(crate) yamux_streams: u32,
    /// Connection-wide ceiling on the sum of receive windows.
    pub(crate) window: usize,
}

impl Plan {
    pub(crate) fn new(limits: &Limits) -> Result<Self, WssError> {
        let by_queue = limits.max_queued_bytes() / YAMUX_CREDIT;
        if by_queue < 3 {
            return Err(WssError::Config(
                "max_queued_bytes is below the 768 KiB a WSS session needs",
            ));
        }
        let streams = u64::from(limits.max_streams_per_session()).min(by_queue - 2);
        // `by_queue` is at most 4096, so these conversions cannot fail.
        let streams = u32::try_from(streams).map_err(|_| WssError::Config("stream cap"))?;
        let window = usize::try_from(limits.max_queued_bytes())
            .map_err(|_| WssError::Config("max_queued_bytes"))?;
        Ok(Self {
            streams,
            yamux_streams: streams + 2,
            window,
        })
    }

    pub(crate) fn yamux_config(&self) -> yamux::Config {
        let mut config = yamux::Config::default();
        // Order matters: yamux asserts window >= credit * streams on every setter.
        config.set_max_num_streams(self.yamux_streams as usize);
        config.set_max_connection_receive_window(Some(self.window));
        // Once the connection is gone nothing buffered is delivered.
        config.set_read_after_close(false);
        config
    }
}

/// The per-session stream cap this transport can carry for `limits`: the smaller of
/// `max_streams_per_session` and what `max_queued_bytes` allows (each stream's receive
/// window starts at 256 KiB and one stream plus one slot are reserved). A05 advertises
/// this value in `HelloAck` on WSS.
pub fn effective_stream_cap(limits: &Limits) -> Result<u32, WssError> {
    Plan::new(limits).map(|plan| plan.streams)
}

/// The exact `host[:port]` of the management endpoint, as clients put it in `Host`.
#[derive(Clone, Eq, PartialEq)]
pub struct ManagementAuthority(String);

impl ManagementAuthority {
    /// Accepts only a plain `host` or `host:port` (ASCII letters, digits, `.`, `-`; port
    /// 1-65535). Userinfo, paths, wildcards and bracketed addresses are refused.
    pub fn parse(authority: &str) -> Result<Self, WssError> {
        let invalid = || WssError::Config("invalid management authority");
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        let host_ok = !host.is_empty()
            && host.len() <= 253
            && host.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
        let port_ok = port.is_none_or(|p| {
            !p.is_empty()
                && p.len() <= 5
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u32>().is_ok_and(|n| (1..=65_535).contains(&n))
        });
        if !host_ok || !port_ok {
            return Err(invalid());
        }
        Ok(Self(authority.to_ascii_lowercase()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn matches_header(&self, header: &[u8]) -> bool {
        header.eq_ignore_ascii_case(self.0.as_bytes())
    }
}

impl fmt::Debug for ManagementAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ManagementAuthority(..)")
    }
}

/// Endpoint-level options fixed before any admission exists.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WssOptions {
    /// Upper bound on connections still in their TLS, upgrade or pending phase.
    /// Excess connections are closed immediately.
    pub max_pending_handshakes: u32,
}

impl Default for WssOptions {
    fn default() -> Self {
        Self {
            max_pending_handshakes: 64,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WssError {
    /// Invalid TLS material, authority, limits or options.
    Config(&'static str),
    /// The loopback socket could not be bound.
    Bind,
    /// The TCP connection could not be made (refused, unreachable).
    Unavailable,
    /// TLS, the upgrade or the pending-admission phase outlived its deadline.
    HandshakeTimeout,
    /// The peer certificate was rejected or TLS failed.
    Tls,
    /// The upgrade was rejected or its response did not negotiate the subprotocol.
    Upgrade,
    /// The connection failed during TLS or the upgrade for another reason.
    Handshake,
    /// The listener or session is closed.
    Closed,
    /// `control` was already used on this connection.
    ControlTaken,
    /// The admission expired before it was bound.
    Expired,
    /// The admitted generation is no longer current.
    StaleGeneration,
    /// The admission was not issued for this connection and session.
    BindingMismatch,
    /// The negotiated transport is not WSS.
    TransportMismatch,
    /// `Negotiated::with_ack` was not applied.
    Unbound,
    /// The negotiated stream cap exceeds what this side's queue cap can carry
    /// ([`effective_stream_cap`]); the peer would be allowed more streams than Yamux
    /// accepts, which ends the whole connection.
    StreamCap,
    /// The lease set is inconsistent.
    Leases(AdmitError),
}

impl fmt::Display for WssError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(what) => write!(f, "invalid WSS configuration: {what}"),
            Self::Bind => f.write_str("could not bind the loopback socket"),
            Self::Unavailable => f.write_str("the endpoint could not be reached"),
            Self::HandshakeTimeout => f.write_str("handshake deadline exceeded"),
            Self::Tls => f.write_str("TLS handshake failed"),
            Self::Upgrade => f.write_str("WebSocket upgrade was rejected"),
            Self::Handshake => f.write_str("connection failed during the handshake"),
            Self::Closed => f.write_str("closed"),
            Self::ControlTaken => f.write_str("control stream already used"),
            Self::Expired => f.write_str("admission expired"),
            Self::StaleGeneration => f.write_str("admission generation is stale"),
            Self::BindingMismatch => f.write_str("admission does not match this connection"),
            Self::TransportMismatch => f.write_str("negotiated transport is not WSS"),
            Self::Unbound => f.write_str("negotiation lacks acknowledged limits"),
            Self::StreamCap => f.write_str("negotiated stream cap exceeds this side's capacity"),
            Self::Leases(e) => write!(f, "invalid leases: {e}"),
        }
    }
}

impl std::error::Error for WssError {}

// ---------------------------------------------------------------------------------
// Close codes

/// WebSocket close code carrying a [`CloseReason`]: the application range, `4000 + code`.
pub(crate) fn close_code(reason: CloseReason) -> u16 {
    4000 + reason_code(reason) as u16
}

/// Anything that is not one of ours is a protocol violation, except the standard "going
/// away" family, which means the peer was unavailable, and a plain normal closure.
pub(crate) fn reason_from_close_code(code: u16) -> CloseReason {
    match code {
        1000 => CloseReason::Normal,
        1001 | 1012 | 1013 => CloseReason::Unavailable,
        4001..=4010 => reason_from_code(u64::from(code - 4000)),
        _ => CloseReason::ProtocolError,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::LimitsConfig;

    #[test]
    fn yamux_enforces_the_configured_receive_credit_ceiling() {
        // Yamux rejects a stream count whose minimum receive credit exceeds
        // the connection window. Probe both sides of that boundary directly.
        // Throughput alone cannot guarantee an auto-grown window on a busy CI host.
        for credits in [3, 5, 16] {
            let limits = Limits::new(LimitsConfig {
                max_queued_bytes: credits * YAMUX_CREDIT,
                max_streams_per_session: 1,
                ..LimitsConfig::default()
            })
            .unwrap();
            let mut config = Plan::new(&limits).unwrap().yamux_config();
            config.set_max_num_streams(credits as usize);
            let above = std::panic::catch_unwind(move || {
                config.set_max_num_streams(credits as usize + 1);
            });
            assert!(
                above.is_err(),
                "Yamux accepted more than {credits} streams of credit"
            );
        }
    }
}
