//! The A05 handshake over a pending R03 WSS connection.

use super::handshake::{ConnectorAuthenticator, HostAdmission, HostAuthenticator};
use super::{ChannelBinder, DeviceSigner, HandshakeError, SessionHandle};
use crate::quic::{CancelTrigger, ChannelBinding};
use crate::transport::{CloseReason, SessionId, Transport};
use crate::wss::{PendingConnection, WssError, WssSession};

impl ChannelBinder for PendingConnection {
    fn transport(&self) -> Transport {
        Transport::Wss
    }

    fn channel_binding(&self, session: SessionId) -> Option<ChannelBinding> {
        PendingConnection::channel_binding(self, session).ok()
    }
}

fn bind_error(error: WssError) -> HandshakeError {
    match error {
        WssError::HandshakeTimeout | WssError::Expired => HandshakeError::Timeout,
        WssError::StaleGeneration => HandshakeError::Superseded,
        WssError::Closed => HandshakeError::Lost,
        WssError::BindingMismatch
        | WssError::TransportMismatch
        | WssError::Unbound
        | WssError::StreamCap
        | WssError::Leases(_) => HandshakeError::Protocol,
        WssError::Config(_)
        | WssError::Bind
        | WssError::Unavailable
        | WssError::Tls
        | WssError::Upgrade
        | WssError::Handshake
        | WssError::ControlTaken => HandshakeError::Internal,
    }
}

/// Host side: authenticate and bind the A05 control stream over the inner TLS session.
pub async fn accept_wss(
    auth: &HostAuthenticator,
    pending: PendingConnection,
) -> Result<(WssSession, crate::wss::WssStream, SessionHandle), HandshakeError> {
    let mut control = match pending.control().await {
        Ok(control) => control,
        Err(_) => {
            pending.refuse(CloseReason::Unavailable);
            return Err(HandshakeError::Lost);
        }
    };
    let admission = match auth.accept(&pending, &mut control).await {
        Ok(admission) => admission,
        Err(error) => {
            pending.refuse(error.close_reason());
            return Err(error);
        }
    };
    let (session, handle) = bind_wss(pending, admission).await?;
    Ok((session, control, handle))
}

/// Bind the admission and activate its owner only after transport checks pass.
pub async fn bind_wss(
    pending: PendingConnection,
    admission: HostAdmission,
) -> Result<(WssSession, SessionHandle), HandshakeError> {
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

/// Connector side: prove the device key, verify host admission and bind the session.
pub async fn connect_wss<K: DeviceSigner>(
    auth: &ConnectorAuthenticator<K>,
    pending: PendingConnection,
) -> Result<(WssSession, crate::wss::WssStream, CancelTrigger), HandshakeError> {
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
