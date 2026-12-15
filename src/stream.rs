//! Transport-neutral reliable stream interface (shared by R02 QUIC and R03 WSS).
//!
//! A session carries many independent, ordered, flow-controlled byte streams. Both
//! transports implement [`ReliableSession`]; forwarding code (R04/R05) depends only on
//! this module. Semantics every implementation must provide:
//!
//! * **Half close.** [`tokio::io::AsyncWriteExt::shutdown`] finishes only the sending
//!   direction; the receiving direction stays readable until the peer finishes or
//!   resets.
//! * **Reset.** [`ReliableStream::reset`] aborts both directions at once. The peer's
//!   reads and writes fail with [`StreamError::Reset`] carrying the [`CloseReason`].
//!   Dropping a stream that was not shut down is a reset with [`CloseReason::Cancelled`],
//!   so an unfinished stream is never mistaken for a complete one.
//! * **Backpressure.** Writes pend instead of buffering without bound. A write that
//!   makes no progress for the operation deadline fails with [`StreamError::Timeout`].
//! * **Caps.** [`ReliableSession::open`] fails fast with [`StreamError::LimitExceeded`]
//!   instead of queueing when the per-session or host-wide stream cap is reached.
//!   Over-cap streams opened by the peer are reset and never surfaced.
//! * **Close.** [`ReliableSession::close`] ends the session with a [`CloseReason`],
//!   fails every stream, and returns only after owned work is gone or its deadline
//!   passes.
//!
//! Errors never carry peer-supplied text, addresses or credentials.

use crate::transport::CloseReason;
use std::fmt;
use std::future::Future;
use std::io;
use tokio::io::{AsyncRead, AsyncWrite};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamError {
    /// The peer (or this side) aborted one stream.
    Reset(CloseReason),
    /// The whole session ended, with the reason it ended for.
    SessionClosed(CloseReason),
    /// The per-session or host-wide stream cap is reached.
    LimitExceeded,
    /// An operation did not complete within its deadline.
    Timeout,
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reset(r) => write!(f, "stream reset ({r:?})"),
            Self::SessionClosed(r) => write!(f, "session closed ({r:?})"),
            Self::LimitExceeded => f.write_str("stream limit reached"),
            Self::Timeout => f.write_str("operation timed out"),
        }
    }
}

impl std::error::Error for StreamError {}

impl StreamError {
    /// Wrap for `AsyncRead`/`AsyncWrite` results; [`StreamError::from_io`] recovers it.
    pub fn into_io(self) -> io::Error {
        let kind = match self {
            Self::Reset(_) => io::ErrorKind::ConnectionReset,
            Self::SessionClosed(_) => io::ErrorKind::NotConnected,
            Self::LimitExceeded => io::ErrorKind::QuotaExceeded,
            Self::Timeout => io::ErrorKind::TimedOut,
        };
        io::Error::new(kind, self)
    }

    pub fn from_io(error: &io::Error) -> Option<Self> {
        error.get_ref()?.downcast_ref::<Self>().copied()
    }
}

/// One bidirectional ordered byte stream.
pub trait ReliableStream: AsyncRead + AsyncWrite + Send + Unpin + 'static {
    /// Abort both directions immediately, discarding unsent and unread data.
    fn reset(&mut self, reason: CloseReason);
}

/// An authenticated, admitted session that opens and accepts reliable streams.
pub trait ReliableSession: Send + Sync {
    type Stream: ReliableStream;

    /// Only admitted QUIC sessions with negotiated datagrams return a channel.
    fn datagrams(&self) -> Option<&crate::quic::QuicSession> {
        None
    }

    /// Open a stream. Fails fast at a cap; never queues behind one.
    fn open(&self) -> impl Future<Output = Result<Self::Stream, StreamError>> + Send;

    /// Wait for the next peer-opened stream. Errors only when the session ends.
    fn accept(&self) -> impl Future<Output = Result<Self::Stream, StreamError>> + Send;

    /// Close with `reason`, then wait for every stream to be released. Errors with
    /// [`StreamError::Timeout`] when owners hold streams past the deadline.
    fn close(&self, reason: CloseReason) -> impl Future<Output = Result<(), StreamError>> + Send;

    /// Resolves with the reason once the session has ended, locally or by the peer.
    fn closed(&self) -> impl Future<Output = CloseReason> + Send;
}
