//! The handshake phase machines. Pure: no I/O, clocks or keys. Every phase/kind pair is
//! listed, so a new message kind or phase fails compilation until it is accepted or
//! rejected explicitly.
//!
//! ```text
//! host:       AwaitHello --Hello--> AwaitAuthenticate --Authenticate--> AwaitConfirm
//!               --Ping--> Admitted
//! connector:  AwaitChallenge --Challenge--> AwaitAck --HelloAck--> AwaitAdmission
//!               --Admission--> Admitted
//! ```
//!
//! `Close` in a waiting phase ends the handshake with the peer's reason. Every other
//! pair, and anything after `Admitted` or `Failed`, is a protocol error.

use crate::transport::Message;

/// A message kind, without its contents.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Hello,
    HelloAck,
    Ping,
    Pong,
    StreamOpen,
    StreamClose,
    AssociationOpen,
    AssociationClose,
    Close,
    Challenge,
    Authenticate,
    Admission,
}

impl Kind {
    pub const ALL: [Kind; 12] = [
        Kind::Hello,
        Kind::HelloAck,
        Kind::Ping,
        Kind::Pong,
        Kind::StreamOpen,
        Kind::StreamClose,
        Kind::AssociationOpen,
        Kind::AssociationClose,
        Kind::Close,
        Kind::Challenge,
        Kind::Authenticate,
        Kind::Admission,
    ];

    pub fn of(message: &Message) -> Kind {
        match message {
            Message::Hello { .. } => Kind::Hello,
            Message::HelloAck { .. } => Kind::HelloAck,
            Message::Ping { .. } => Kind::Ping,
            Message::Pong { .. } => Kind::Pong,
            Message::StreamOpen(_) => Kind::StreamOpen,
            Message::StreamClose { .. } => Kind::StreamClose,
            Message::AssociationOpen { .. } => Kind::AssociationOpen,
            Message::AssociationClose { .. } => Kind::AssociationClose,
            Message::Close { .. } => Kind::Close,
            Message::Challenge { .. } => Kind::Challenge,
            Message::Authenticate { .. } => Kind::Authenticate,
            Message::Admission { .. } => Kind::Admission,
        }
    }
}

/// Outcome of one received frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step<P> {
    /// Accept the frame and move to the phase.
    Next(P),
    /// The peer ended the handshake with `Close`.
    PeerClosed,
    /// Protocol error.
    Reject,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostPhase {
    AwaitHello,
    AwaitAuthenticate,
    /// Admission sent; waiting for the connector's confirming `Ping`.
    AwaitConfirm,
    Admitted,
    Failed,
}

impl HostPhase {
    pub const ALL: [HostPhase; 5] = [
        HostPhase::AwaitHello,
        HostPhase::AwaitAuthenticate,
        HostPhase::AwaitConfirm,
        HostPhase::Admitted,
        HostPhase::Failed,
    ];

    pub fn step(self, kind: Kind) -> Step<HostPhase> {
        use HostPhase::*;
        use Kind as K;
        match (self, kind) {
            (AwaitHello, K::Hello) => Step::Next(AwaitAuthenticate),
            (AwaitAuthenticate, K::Authenticate) => Step::Next(AwaitConfirm),
            (AwaitConfirm, K::Ping) => Step::Next(Admitted),
            (AwaitHello | AwaitAuthenticate | AwaitConfirm, K::Close) => Step::PeerClosed,
            (
                AwaitHello,
                K::HelloAck
                | K::Ping
                | K::Pong
                | K::StreamOpen
                | K::StreamClose
                | K::AssociationOpen
                | K::AssociationClose
                | K::Challenge
                | K::Authenticate
                | K::Admission,
            ) => Step::Reject,
            (
                AwaitAuthenticate,
                K::Hello
                | K::HelloAck
                | K::Ping
                | K::Pong
                | K::StreamOpen
                | K::StreamClose
                | K::AssociationOpen
                | K::AssociationClose
                | K::Challenge
                | K::Admission,
            ) => Step::Reject,
            (
                AwaitConfirm,
                K::Hello
                | K::HelloAck
                | K::Pong
                | K::StreamOpen
                | K::StreamClose
                | K::AssociationOpen
                | K::AssociationClose
                | K::Challenge
                | K::Authenticate
                | K::Admission,
            ) => Step::Reject,
            (
                Admitted | Failed,
                K::Hello
                | K::HelloAck
                | K::Ping
                | K::Pong
                | K::StreamOpen
                | K::StreamClose
                | K::AssociationOpen
                | K::AssociationClose
                | K::Close
                | K::Challenge
                | K::Authenticate
                | K::Admission,
            ) => Step::Reject,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectorPhase {
    AwaitChallenge,
    AwaitAck,
    AwaitAdmission,
    Admitted,
    Failed,
}

impl ConnectorPhase {
    pub const ALL: [ConnectorPhase; 5] = [
        ConnectorPhase::AwaitChallenge,
        ConnectorPhase::AwaitAck,
        ConnectorPhase::AwaitAdmission,
        ConnectorPhase::Admitted,
        ConnectorPhase::Failed,
    ];

    pub fn step(self, kind: Kind) -> Step<ConnectorPhase> {
        use ConnectorPhase::*;
        use Kind as K;
        match (self, kind) {
            (AwaitChallenge, K::Challenge) => Step::Next(AwaitAck),
            (AwaitAck, K::HelloAck) => Step::Next(AwaitAdmission),
            (AwaitAdmission, K::Admission) => Step::Next(Admitted),
            (AwaitChallenge | AwaitAck | AwaitAdmission, K::Close) => Step::PeerClosed,
            (
                AwaitChallenge,
                K::Hello
                | K::HelloAck
                | K::Ping
                | K::Pong
                | K::StreamOpen
                | K::StreamClose
                | K::AssociationOpen
                | K::AssociationClose
                | K::Authenticate
                | K::Admission,
            ) => Step::Reject,
            (
                AwaitAck,
                K::Hello
                | K::Ping
                | K::Pong
                | K::StreamOpen
                | K::StreamClose
                | K::AssociationOpen
                | K::AssociationClose
                | K::Challenge
                | K::Authenticate
                | K::Admission,
            ) => Step::Reject,
            (
                AwaitAdmission,
                K::Hello
                | K::HelloAck
                | K::Ping
                | K::Pong
                | K::StreamOpen
                | K::StreamClose
                | K::AssociationOpen
                | K::AssociationClose
                | K::Challenge
                | K::Authenticate,
            ) => Step::Reject,
            (
                Admitted | Failed,
                K::Hello
                | K::HelloAck
                | K::Ping
                | K::Pong
                | K::StreamOpen
                | K::StreamClose
                | K::AssociationOpen
                | K::AssociationClose
                | K::Close
                | K::Challenge
                | K::Authenticate
                | K::Admission,
            ) => Step::Reject,
        }
    }
}
