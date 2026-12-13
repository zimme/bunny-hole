//! The A05 handshake over a pending R02 QUIC connection.

use super::handshake::{ConnectorAuthenticator, HostAuthenticator, reason_error};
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
        QuicError::Cancelled(reason) => reason_error(reason),
        QuicError::Closed => HandshakeError::Lost,
        QuicError::BindingMismatch
        | QuicError::TransportMismatch
        | QuicError::Unbound
        | QuicError::DatagramsUnsupported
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
    let session = pending.bind(admission.admitted).map_err(bind_error)?;
    Ok((session, control, admission.handle))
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
