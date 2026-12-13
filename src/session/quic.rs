//! The A05 handshake over a pending R02 QUIC connection.

use super::handshake::{ConnectorAuthenticator, HostAdmission, HostAuthenticator, reason_error};
use super::{ChannelBinder, DeviceSigner, HandshakeError, SessionHandle};
use crate::quic::{
    CancelTrigger, ChannelBinding, PendingConnection, QuicError, QuicSession, QuicStream,
};
use crate::transport::{SessionId, Transport};

impl ChannelBinder for PendingConnection {
    fn transport(&self) -> Transport {
        Transport::Quic
    }

    fn channel_binding(&self, session: SessionId) -> Option<ChannelBinding> {
        PendingConnection::channel_binding(self, session).ok()
    }
}

fn bind_error(error: QuicError) -> HandshakeError {
    match error {
        QuicError::HandshakeTimeout | QuicError::Expired => HandshakeError::Timeout,
        QuicError::StaleGeneration => HandshakeError::Superseded,
        QuicError::Cancelled(reason) | QuicError::PeerClosed(reason) => reason_error(reason),
        QuicError::Closed => HandshakeError::Lost,
        QuicError::BindingMismatch
        | QuicError::TransportMismatch
        | QuicError::Unbound
        | QuicError::DatagramsUnsupported
        | QuicError::DatagramTooLarge
        | QuicError::DatagramQueueFull
        | QuicError::DatagramTimeout
        | QuicError::Leases(_) => HandshakeError::Protocol,
        QuicError::Config(_) | QuicError::Bind | QuicError::Tls | QuicError::Handshake => {
            HandshakeError::Internal
        }
    }
}

/// Host side: accept the control stream, authenticate, admit and bind. A failure closes
/// the connection with the typed reason. The returned control stream stays open for
/// session control frames; the handle goes to the session's runtime.
pub async fn accept_quic(
    auth: &HostAuthenticator,
    pending: PendingConnection,
) -> Result<(QuicSession, QuicStream, SessionHandle), HandshakeError> {
    let mut control = match pending.control().await {
        Ok(control) => control,
        Err(error) => {
            let error = match error {
                QuicError::HandshakeTimeout => HandshakeError::Timeout,
                _ => HandshakeError::Lost,
            };
            pending.refuse(error.close_reason());
            return Err(error);
        }
    };
    let admission = match auth.accept(&pending, &mut control).await {
        Ok(admission) => admission,
        Err(error) => {
            pending.refuse(error.close_reason());
            return Err(error);
        }
    };
    let (session, handle) = bind_quic(pending, admission).await?;
    Ok((session, control, handle))
}

/// Host side, after [`HostAuthenticator::accept`]: bind the admission on its connection
/// and only then make it the enrollment's live session, replacing (and waiting, bounded,
/// for) the previous one. A handshake that fails or is abandoned before this point
/// leaves the live session in place; its pending handle is released unbound.
pub async fn bind_quic(
    pending: PendingConnection,
    admission: HostAdmission,
) -> Result<(QuicSession, SessionHandle), HandshakeError> {
    let HostAdmission { admitted, handle } = admission;
    let mut predecessor = None;
    let session = pending
        .bind_committed(admitted, || {
            predecessor = handle.activate()?;
            Ok(())
        })
        .map_err(bind_error)?;
    if let Some(predecessor) = predecessor {
        predecessor.settle().await;
    }
    Ok((session, handle))
}

/// Connector side: open the control stream, prove the device key, verify the host
/// admission and bind. A failure closes the connection with the typed reason.
pub async fn connect_quic<K: DeviceSigner>(
    auth: &ConnectorAuthenticator<K>,
    pending: PendingConnection,
) -> Result<(QuicSession, QuicStream, CancelTrigger), HandshakeError> {
    let mut control = match pending.control().await {
        Ok(control) => control,
        Err(_) => {
            pending.refuse(HandshakeError::Unreachable.close_reason());
            return Err(HandshakeError::Unreachable);
        }
    };
    let admission = match auth.connect(&pending, &mut control).await {
        Ok(admission) => admission,
        Err(error) => {
            pending.refuse(error.close_reason());
            return Err(error);
        }
    };
    let session = pending.bind(admission.admitted).map_err(bind_error)?;
    Ok((session, control, admission.cancel))
}
