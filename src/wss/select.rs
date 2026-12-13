//! Transport selection: when a QUIC failure may fall back to WSS. A pure rule, so the
//! no-downgrade guarantee is testable without any network.
//!
//! WSS is attempted only when QUIC failed because the transport itself is unavailable
//! (nothing answered, the path drops UDP) **and** the identity is valid. A failure that
//! says anything about who the peers are or what they may do (authentication, a rejected
//! certificate, policy, a protocol violation) ends the attempt: retrying over another
//! transport would only try to get around the check that just refused it.

use super::WssError;
use crate::quic::QuicError;
use crate::session::HandshakeError;
use crate::stream::StreamError;
use crate::transport::CloseReason;

/// What a failed connection attempt established about the failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FailureClass {
    /// No peer answered or the path is blocked; says nothing about trust.
    TransportUnavailable,
    /// Identity or admission proof failed (bad, expired or mismatched).
    Authentication,
    /// The peer certificate or TLS was rejected.
    Certificate,
    /// A policy or generation check refused the session.
    Policy,
    /// The peer or local configuration violated the protocol.
    Protocol,
}

/// Whether the host-supplied identity (enrollment, descriptor, admission state) is valid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Identity {
    Valid,
    Invalid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Selection {
    /// QUIC succeeded; keep it.
    Quic,
    /// Try WSS.
    Wss,
    /// Do not try another transport.
    Stop(FailureClass),
}

/// The only rule that selects WSS.
pub fn select_after_quic(quic: Result<(), FailureClass>, identity: Identity) -> Selection {
    match (quic, identity) {
        (Ok(()), _) => Selection::Quic,
        (Err(FailureClass::TransportUnavailable), Identity::Valid) => Selection::Wss,
        // Unavailable transport but an identity that is not valid: nothing to fall back
        // with, and an identity failure never falls back.
        (Err(FailureClass::TransportUnavailable), Identity::Invalid) => {
            Selection::Stop(FailureClass::Authentication)
        }
        (Err(class), _) => Selection::Stop(class),
    }
}

/// Select WSS after a completed QUIC attempt only when A05 explicitly allows fallback.
pub fn select_after_quic_handshake(error: &HandshakeError) -> Selection {
    if error.permits_fallback() {
        return Selection::Wss;
    }
    let class = match error {
        HandshakeError::AuthenticationFailed | HandshakeError::NotEnrolled => {
            FailureClass::Authentication
        }
        HandshakeError::PendingApproval
        | HandshakeError::ApprovalExpired
        | HandshakeError::Revoked
        | HandshakeError::Superseded
        | HandshakeError::Refused(CloseReason::PendingApproval)
        | HandshakeError::Refused(CloseReason::ApprovalExpired)
        | HandshakeError::Refused(CloseReason::Revoked)
        | HandshakeError::Refused(CloseReason::Superseded)
        | HandshakeError::Refused(CloseReason::RouteGone) => FailureClass::Policy,
        HandshakeError::Refused(reason) => classify_reason(*reason),
        _ => FailureClass::Protocol,
    };
    Selection::Stop(class)
}

/// Classify a QUIC failure. Exhaustive, so a new variant must be classified here.
pub fn classify_quic(error: &QuicError) -> FailureClass {
    match error {
        // Nothing answered, the socket could not be used, or the path reset the
        // connection: the only outcomes that say the transport is unavailable.
        QuicError::Bind | QuicError::HandshakeTimeout | QuicError::Closed => {
            FailureClass::TransportUnavailable
        }
        // The peer answered and decided: its reason is the classification.
        QuicError::PeerClosed(reason) | QuicError::Cancelled(reason) => classify_reason(*reason),
        // A QUIC-level failure from a peer that did answer.
        QuicError::Handshake => FailureClass::Protocol,
        QuicError::Tls => FailureClass::Certificate,
        QuicError::Expired | QuicError::BindingMismatch => FailureClass::Authentication,
        QuicError::StaleGeneration | QuicError::Leases(_) => FailureClass::Policy,
        QuicError::Config(_)
        | QuicError::TransportMismatch
        | QuicError::Unbound
        | QuicError::DatagramsUnsupported
        | QuicError::DatagramTooLarge
        | QuicError::DatagramQueueFull
        | QuicError::DatagramTimeout => FailureClass::Protocol,
    }
}

/// What a peer's close reason says. Only `Unavailable` means the transport is unavailable;
/// every other reason is a decision of the peer, never to be routed around.
fn classify_reason(reason: CloseReason) -> FailureClass {
    match reason {
        CloseReason::Unavailable => FailureClass::TransportUnavailable,
        CloseReason::Revoked
        | CloseReason::Superseded
        | CloseReason::RouteGone
        | CloseReason::PendingApproval
        | CloseReason::ApprovalExpired => FailureClass::Policy,
        CloseReason::AuthenticationFailed | CloseReason::NotEnrolled => {
            FailureClass::Authentication
        }
        CloseReason::Normal
        | CloseReason::Cancelled
        | CloseReason::Timeout
        | CloseReason::LimitExceeded
        | CloseReason::ProtocolError
        | CloseReason::Internal => FailureClass::Protocol,
    }
}

/// Classify a stream failure (for example on the control stream) by the same rule as
/// [`classify_quic`]: only a peer that reports `Unavailable` (or a deadline) is an
/// unavailable transport.
pub fn classify_stream(error: &StreamError) -> FailureClass {
    match error {
        StreamError::Reset(reason) | StreamError::SessionClosed(reason) => classify_reason(*reason),
        StreamError::Timeout => FailureClass::TransportUnavailable,
        StreamError::LimitExceeded => FailureClass::Protocol,
    }
}

/// Classify a WSS failure (for the caller's retry policy; there is no further fallback).
pub fn classify_wss(error: &WssError) -> FailureClass {
    match error {
        WssError::Bind
        | WssError::Unavailable
        | WssError::HandshakeTimeout
        | WssError::Handshake
        | WssError::Closed => FailureClass::TransportUnavailable,
        WssError::Tls => FailureClass::Certificate,
        WssError::Expired | WssError::BindingMismatch => FailureClass::Authentication,
        WssError::StaleGeneration | WssError::Leases(_) | WssError::Upgrade => FailureClass::Policy,
        WssError::Config(_)
        | WssError::ControlTaken
        | WssError::TransportMismatch
        | WssError::Unbound
        | WssError::StreamCap => FailureClass::Protocol,
    }
}
