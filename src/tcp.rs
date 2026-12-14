//! Bounded TCP origin forwarding for one admitted reliable stream.
//!
//! The caller obtains the authorization from A06, verifies it again at the route
//! effect boundary, and only then converts its immutable TCP destination to a
//! [`TcpTarget`]. This module never accepts a viewer supplied address.

use crate::policy::{Authorization, Destination, PublicBinding};
use crate::quic::CancelToken;
use crate::stream::{ReliableStream, StreamError};
use crate::transport::CloseReason;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// A TCP address taken from an A06 authorization decision.
///
/// Its fields are private so forwarding code cannot accidentally derive a connector
/// target from a public listener address or viewer metadata.
#[derive(Eq, PartialEq)]
pub struct TcpTarget {
    address: SocketAddr,
}

impl std::fmt::Debug for TcpTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TcpTarget([redacted])")
    }
}

impl TcpTarget {
    pub(crate) fn from_connector_local_port(port: std::num::NonZeroU16) -> Self {
        Self {
            address: ([127, 0, 0, 1], port.get()).into(),
        }
    }

    /// Convert a current policy snapshot into the only target accepted by this module.
    /// The caller must recheck the authorization in the transaction that activates the
    /// forwarding effect, as required by A04/A06.
    pub fn from_authorization(authorization: &Authorization, now: u64) -> Result<Self, TcpError> {
        if authorization.expires_at() <= now {
            return Err(TcpError::LeaseExpired);
        }
        match (authorization.public(), authorization.destination()) {
            (PublicBinding::Tcp(_), Destination::Tcp(address)) => Ok(Self { address: *address }),
            _ => Err(TcpError::NotTcpLease),
        }
    }
}

/// Deliberately sanitized forwarding failures. No address or peer supplied text is
/// included in `Display` or `Debug`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpError {
    NotTcpLease,
    LeaseExpired,
    Cancelled(CloseReason),
    ConnectTimeout,
    TargetUnavailable,
    Stream(StreamError),
    OperationTimeout,
}

impl std::fmt::Display for TcpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotTcpLease => f.write_str("route is not an authorized TCP lease"),
            Self::LeaseExpired => f.write_str("TCP lease expired"),
            Self::Cancelled(reason) => write!(f, "TCP forwarding cancelled ({reason:?})"),
            Self::ConnectTimeout => f.write_str("TCP target connection timed out"),
            Self::TargetUnavailable => f.write_str("TCP target is unavailable"),
            Self::Stream(error) => write!(f, "reliable stream failed ({error})"),
            Self::OperationTimeout => f.write_str("TCP forwarding operation timed out"),
        }
    }
}

impl std::error::Error for TcpError {}

/// Connect one accepted reliable stream to the destination carried by an A06 TCP
/// authorization and copy bytes in both directions. Each pump has one fixed 16 KiB
/// buffer; reads and writes have an idle operation deadline. EOF half closes only the
/// corresponding write side. Dropping this future cancels both pumps and drops the
/// reliable stream, which resets it instead of treating truncation as clean EOF.
pub async fn forward_tcp<S: ReliableStream>(
    mut stream: S,
    target: TcpTarget,
    operation_timeout: Duration,
    mut cancel: CancelToken,
) -> Result<(), TcpError> {
    let connected = tokio::select! {
        biased;
        reason = cancel.cancelled() => {
            stream.reset(reason);
            return Err(TcpError::Cancelled(reason));
        }
        result = timeout(operation_timeout, TcpStream::connect(target.address)) => match result {
            Err(_) => {
                stream.reset(CloseReason::Timeout);
                return Err(TcpError::ConnectTimeout);
            }
            Ok(Err(_)) => {
                stream.reset(CloseReason::Unavailable);
                return Err(TcpError::TargetUnavailable);
            }
            Ok(Ok(socket)) => socket,
        }
    };
    connected.set_nodelay(true).ok();
    let (stream_read, stream_write) = tokio::io::split(stream);
    let (target_read, target_write) = connected.into_split();
    let mut stream_read = stream_read;
    let mut stream_write = stream_write;
    let mut target_read = target_read;
    let mut target_write = target_write;

    let pumps = async {
        tokio::try_join!(
            pump(&mut stream_read, &mut target_write, operation_timeout, true),
            pump(
                &mut target_read,
                &mut stream_write,
                operation_timeout,
                false
            ),
        )
    };
    let outcome = tokio::select! {
        biased;
        reason = cancel.cancelled() => Outcome::Cancelled(reason),
        result = pumps => Outcome::Pumps(result),
    };
    // Reunite the reliable halves so errors can reset it with an explicit reason.
    let mut stream = stream_read.unsplit(stream_write);
    match outcome {
        Outcome::Cancelled(reason) => {
            stream.reset(reason);
            Err(TcpError::Cancelled(reason))
        }
        Outcome::Pumps(Ok(_)) => Ok(()),
        Outcome::Pumps(Err(PumpError::Stream(error))) => {
            stream.reset(CloseReason::Unavailable);
            Err(TcpError::Stream(error))
        }
        Outcome::Pumps(Err(PumpError::Target)) => {
            stream.reset(CloseReason::Unavailable);
            Err(TcpError::TargetUnavailable)
        }
        Outcome::Pumps(Err(PumpError::Timeout)) => {
            stream.reset(CloseReason::Timeout);
            Err(TcpError::OperationTimeout)
        }
    }
}

enum Outcome {
    Cancelled(CloseReason),
    Pumps(Result<(u64, u64), PumpError>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PumpError {
    Stream(StreamError),
    Target,
    Timeout,
}

async fn pump<R, W>(
    reader: &mut R,
    writer: &mut W,
    operation_timeout: Duration,
    source_is_stream: bool,
) -> Result<u64, PumpError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = [0_u8; 16 * 1024];
    let mut copied = 0_u64;
    loop {
        let count = timeout(operation_timeout, reader.read(&mut buffer))
            .await
            .map_err(|_| PumpError::Timeout)?
            .map_err(|error| classify_io(error, source_is_stream))?;
        if count == 0 {
            timeout(operation_timeout, writer.shutdown())
                .await
                .map_err(|_| PumpError::Timeout)?
                .map_err(|error| classify_io(error, !source_is_stream))?;
            return Ok(copied);
        }
        timeout(operation_timeout, writer.write_all(&buffer[..count]))
            .await
            .map_err(|_| PumpError::Timeout)?
            .map_err(|error| classify_io(error, !source_is_stream))?;
        copied = copied.saturating_add(count as u64);
    }
}

fn classify_io(error: io::Error, stream_side: bool) -> PumpError {
    if stream_side {
        if let Some(error) = StreamError::from_io(&error) {
            return PumpError::Stream(error);
        }
        PumpError::Stream(StreamError::SessionClosed(CloseReason::Unavailable))
    } else {
        PumpError::Target
    }
}
