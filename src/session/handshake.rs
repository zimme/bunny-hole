//! Both ends of the A05 handshake over a transport-neutral control stream.

use super::machine::{ConnectorPhase, HostPhase, Kind, Step};
use super::owner::{IssueError, SessionOwner};
use super::{
    AdmissionTerms, ChannelBinder, DeviceSigner, HandshakeConfig, HandshakeError, SessionHandle,
    Transcript, admission_message, device_proof_message, millis,
};
use crate::identity::{EnrollmentId, Entropy, HostIdentity, PublicKey};
use crate::policy::PolicyError;
use crate::quic::{AdmittedSession, CancelTrigger, CurrentGeneration, cancel_pair};
use crate::stream::StreamError;
use crate::transport::{
    Capabilities, CloseReason, HEADER_LEN, Limits, Message, Opaque, SessionId, Transport,
    decode_payload, encode_frame, parse_header,
};
use std::fmt;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, timeout_at};

// A WSS data stream consumes a Yamux receive window. Sign only terms
// that both the configured session limit and the receive budget can support.
fn stream_cap(transport: Transport, limits: &Limits) -> Result<u32, HandshakeError> {
    match transport {
        Transport::Quic => Ok(limits.max_streams_per_session()),
        Transport::Wss => {
            crate::wss::effective_stream_cap(limits).map_err(|_| HandshakeError::Protocol)
        }
    }
}

/// Bound on the best-effort `Close` sent after a failed handshake.
const CLOSE_GRACE: Duration = Duration::from_millis(250);

// ---------------------------------------------------------------------------------
// Frame I/O

/// How a lost connection is reported: before the challenge it is a transport outcome
/// (fallback may be tried), after it is not.
#[derive(Clone, Copy)]
enum Stage {
    BeforeChallenge,
    AfterChallenge,
}

fn lost(stage: Stage) -> HandshakeError {
    match stage {
        Stage::BeforeChallenge => HandshakeError::Unreachable,
        Stage::AfterChallenge => HandshakeError::Lost,
    }
}

fn io_error(error: &io::Error, stage: Stage) -> HandshakeError {
    match StreamError::from_io(error) {
        Some(StreamError::SessionClosed(reason) | StreamError::Reset(reason)) => match reason {
            CloseReason::Unavailable | CloseReason::Cancelled => lost(stage),
            other => HandshakeError::Refused(other),
        },
        Some(StreamError::Timeout) => HandshakeError::Timeout,
        _ => lost(stage),
    }
}

async fn read_exact<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    buf: &mut [u8],
    stage: Stage,
) -> Result<(), HandshakeError> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = poll_fn(|cx| {
            let mut rb = ReadBuf::new(&mut buf[filled..]);
            match Pin::new(&mut *stream).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(rb.filled().len())),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
        .map_err(|e| io_error(&e, stage))?;
        if n == 0 {
            return Err(lost(stage));
        }
        filled += n;
    }
    Ok(())
}

/// One frame; the length cap is checked on the header before the payload is allocated.
async fn read_message<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    limits: &Limits,
    stage: Stage,
) -> Result<Message, HandshakeError> {
    let mut head = [0u8; HEADER_LEN];
    read_exact(stream, &mut head, stage).await?;
    let header = parse_header(&head, limits).map_err(|_| HandshakeError::Protocol)?;
    let mut payload = vec![0u8; header.len as usize];
    read_exact(stream, &mut payload, stage).await?;
    decode_payload(header.kind, &payload, limits).map_err(|_| HandshakeError::Protocol)
}

async fn write_all<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    mut bytes: &[u8],
    stage: Stage,
) -> Result<(), HandshakeError> {
    while !bytes.is_empty() {
        let n = poll_fn(|cx| Pin::new(&mut *stream).poll_write(cx, bytes))
            .await
            .map_err(|e| io_error(&e, stage))?;
        if n == 0 {
            return Err(lost(stage));
        }
        bytes = &bytes[n..];
    }
    poll_fn(|cx| Pin::new(&mut *stream).poll_flush(cx))
        .await
        .map_err(|e| io_error(&e, stage))
}

async fn send<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    message: &Message,
    limits: &Limits,
    deadline: Instant,
    stage: Stage,
) -> Result<(), HandshakeError> {
    let frame = encode_frame(message, limits).map_err(|_| HandshakeError::Internal)?;
    timeout_at(deadline, write_all(stream, &frame, stage))
        .await
        .map_err(|_| HandshakeError::Timeout)?
}

/// Read the next frame within `deadline` and advance `phase` by the machine.
async fn receive<P: Copy, S: AsyncRead + Unpin + ?Sized>(
    phase: &mut P,
    step: fn(P, Kind) -> Step<P>,
    stream: &mut S,
    limits: &Limits,
    deadline: Instant,
    stage: Stage,
) -> Result<Message, HandshakeError> {
    let message = timeout_at(deadline, read_message(stream, limits, stage))
        .await
        .map_err(|_| HandshakeError::Timeout)??;
    match step(*phase, Kind::of(&message)) {
        Step::Next(next) => {
            *phase = next;
            Ok(message)
        }
        Step::PeerClosed => match message {
            Message::Close { reason } => Err(HandshakeError::Refused(reason)),
            _ => Err(HandshakeError::Protocol),
        },
        Step::Reject => Err(HandshakeError::Protocol),
    }
}

/// Tell the peer why, unless it already ended the handshake itself.
async fn send_close<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    error: HandshakeError,
    limits: &Limits,
) {
    if matches!(
        error,
        HandshakeError::Refused(_) | HandshakeError::Lost | HandshakeError::Unreachable
    ) {
        return;
    }
    let close = Message::Close {
        reason: error.close_reason(),
    };
    let _ = send(
        stream,
        &close,
        limits,
        Instant::now() + CLOSE_GRACE,
        Stage::AfterChallenge,
    )
    .await;
}

fn issuance_error(error: IssueError) -> HandshakeError {
    let error = match error {
        IssueError::Closed => return HandshakeError::ShuttingDown,
        IssueError::Policy(error) => error,
    };
    match error {
        PolicyError::NotFound => HandshakeError::NotEnrolled,
        PolicyError::NotActive => HandshakeError::PendingApproval,
        PolicyError::Expired => HandshakeError::ApprovalExpired,
        PolicyError::Revoked => HandshakeError::Revoked,
        _ => HandshakeError::Internal,
    }
}

pub(crate) fn reason_error(reason: CloseReason) -> HandshakeError {
    match reason {
        CloseReason::Revoked => HandshakeError::Revoked,
        CloseReason::Superseded => HandshakeError::Superseded,
        other => HandshakeError::Refused(other),
    }
}

// ---------------------------------------------------------------------------------
// Host

/// The host end: challenges, verifies the device proof and issues the admission.
pub struct HostAuthenticator {
    identity: Arc<HostIdentity>,
    owner: Arc<SessionOwner>,
    limits: Limits,
    config: HandshakeConfig,
    datagrams: bool,
    entropy: Mutex<Box<dyn Entropy + Send>>,
}

/// A verified host-side admission: bind `admitted` on the same connection and give
/// `handle` to the session's runtime.
#[derive(Debug)]
pub struct HostAdmission {
    pub admitted: AdmittedSession,
    pub handle: SessionHandle,
}

impl HostAuthenticator {
    /// `datagrams` offers QUIC datagrams (only on QUIC, and only when the endpoint
    /// enables them).
    pub fn new(
        identity: Arc<HostIdentity>,
        owner: Arc<SessionOwner>,
        limits: Limits,
        config: HandshakeConfig,
        datagrams: bool,
        entropy: Box<dyn Entropy + Send>,
    ) -> Self {
        Self {
            identity,
            owner,
            limits,
            config,
            datagrams,
            entropy: Mutex::new(entropy),
        }
    }

    pub fn owner(&self) -> &Arc<SessionOwner> {
        &self.owner
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    fn random<const N: usize>(&self) -> Result<[u8; N], HandshakeError> {
        let mut out = [0u8; N];
        self.entropy
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .fill(&mut out)
            .map_err(|_| HandshakeError::Internal)?;
        Ok(out)
    }

    /// Run the host side on `control`. On failure a best-effort `Close` with the typed
    /// reason is sent; the caller must then close the connection with
    /// [`HandshakeError::close_reason`].
    pub async fn accept<B, S>(
        &self,
        binder: &B,
        control: &mut S,
    ) -> Result<HostAdmission, HandshakeError>
    where
        B: ChannelBinder + ?Sized,
        S: AsyncRead + AsyncWrite + Unpin + ?Sized,
    {
        match self.run(binder, control).await {
            Ok(admission) => Ok(admission),
            Err(error) => {
                send_close(control, error, &self.limits).await;
                Err(error)
            }
        }
    }

    async fn run<B, S>(&self, binder: &B, control: &mut S) -> Result<HostAdmission, HandshakeError>
    where
        B: ChannelBinder + ?Sized,
        S: AsyncRead + AsyncWrite + Unpin + ?Sized,
    {
        let limits = &self.limits;
        let phase_timeout = self.config.phase_timeout();
        let mut phase = HostPhase::AwaitHello;
        let step = HostPhase::step;

        // Phase 1: Hello.
        let hello = receive(
            &mut phase,
            step,
            control,
            limits,
            Instant::now() + phase_timeout,
            Stage::AfterChallenge,
        )
        .await?;
        let Message::Hello {
            capabilities: offer,
        } = hello
        else {
            return Err(HandshakeError::Protocol);
        };
        let transport = binder.transport();
        if offer.transport() != transport {
            return Err(HandshakeError::Protocol);
        }
        let own = Capabilities::new(transport, self.datagrams && transport == Transport::Quic)
            .map_err(|_| HandshakeError::Internal)?;
        let negotiated = own
            .negotiate(&offer)
            .map_err(|_| HandshakeError::Protocol)?;

        // Phase 2: Challenge, then Authenticate before the challenge expires.
        let session = SessionId::new(self.random::<16>()?).map_err(|_| HandshakeError::Internal)?;
        let nonce = self.random::<32>()?;
        let binding = binder
            .channel_binding(session)
            .ok_or(HandshakeError::Internal)?;
        let challenge_ms = millis(self.config.challenge_ttl());
        let challenge_deadline = Instant::now() + self.config.challenge_ttl();
        send(
            control,
            &Message::Challenge {
                session,
                nonce: Opaque(nonce),
                expires_in_ms: challenge_ms,
            },
            limits,
            Instant::now() + phase_timeout,
            Stage::AfterChallenge,
        )
        .await?;
        let authenticate = receive(
            &mut phase,
            step,
            control,
            limits,
            (Instant::now() + phase_timeout).min(challenge_deadline),
            Stage::AfterChallenge,
        )
        .await?;
        let Message::Authenticate {
            enrollment,
            device_key,
            max_streams,
            max_datagram_bytes,
            signature,
        } = authenticate
        else {
            return Err(HandshakeError::Protocol);
        };
        if Instant::now() >= challenge_deadline {
            return Err(HandshakeError::Timeout);
        }
        if (max_datagram_bytes > 0) != offer.datagrams() {
            return Err(HandshakeError::Protocol);
        }
        let device = PublicKey::from_slice(device_key.0.as_slice())
            .map_err(|_| HandshakeError::AuthenticationFailed)?;
        let enrollment = EnrollmentId(enrollment.0);
        let transcript = Transcript {
            host: self.identity.public_key(),
            device: device.clone(),
            enrollment,
            session,
            nonce,
            binding,
            transport,
            offer_datagrams: offer.datagrams(),
            connector_max_streams: max_streams,
            connector_max_datagram_bytes: max_datagram_bytes,
            challenge_ms,
        };
        let presented_signature = crate::identity::Signature::from_slice(signature.0.as_slice())
            .map_err(|_| HandshakeError::AuthenticationFailed)?;
        if !device.verify(&device_proof_message(&transcript), &presented_signature) {
            return Err(HandshakeError::AuthenticationFailed);
        }

        // Negotiated limits: the minimum of both sides.
        let streams = max_streams.min(stream_cap(transport, limits)?);
        let datagram_bytes = if negotiated.udp_available() {
            max_datagram_bytes.min(limits.max_datagram_bytes())
        } else {
            0
        };
        let negotiated = negotiated
            .with_ack(limits, streams, datagram_bytes)
            .map_err(|_| HandshakeError::Protocol)?;

        // Final active-device check and generation. The session stays pending, and the
        // live one untouched, until the transport binds it (`SessionHandle::activate`).
        let owner = Arc::clone(&self.owner);
        // One blocking job per store. The job owns the permit even if its caller
        // times out. A result abandoned by the caller drops its pending handle.
        let issued = timeout_at(Instant::now() + phase_timeout, async move {
            let permit = Arc::clone(&owner.store_worker)
                .acquire_owned()
                .await
                .map_err(|_| HandshakeError::Internal)?;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                owner.issue(enrollment, device, session)
            })
            .await
            .map_err(|_| HandshakeError::Internal)?
            .map_err(issuance_error)
        })
        .await
        .map_err(|_| HandshakeError::Timeout)??;
        if let Some(reason) = issued.token.reason() {
            return Err(reason_error(reason));
        }

        // Phase 3: HelloAck and the signed admission.
        let admission_ms = millis(self.config.admission_ttl());
        let expires_at = std::time::Instant::now() + self.config.admission_ttl();
        let terms = AdmissionTerms {
            generation: issued.issue.generation,
            datagrams: negotiated.udp_available(),
            max_streams: streams,
            max_datagram_bytes: datagram_bytes,
            admission_ms,
        };
        let host_signature = self.identity.sign(&admission_message(&transcript, &terms));
        let deadline = Instant::now() + phase_timeout;
        send(
            control,
            &Message::HelloAck {
                capabilities: Capabilities::new(transport, negotiated.udp_available())
                    .map_err(|_| HandshakeError::Internal)?,
                max_streams: streams,
                max_datagram_bytes: datagram_bytes,
            },
            limits,
            deadline,
            Stage::AfterChallenge,
        )
        .await?;
        send(
            control,
            &Message::Admission {
                session,
                generation: issued.issue.generation,
                expires_in_ms: admission_ms,
                signature: crate::transport::OpaqueBox(host_signature.into_bytes()),
            },
            limits,
            deadline,
            Stage::AfterChallenge,
        )
        .await?;

        // Phase 4: the connector confirms it verified this admission with a `Ping`
        // carrying the admitted generation. Only a confirmed session may replace the
        // live one, so a connector that authenticates and then goes away (or never
        // receives the admission) leaves the live session in place.
        let confirm = receive(
            &mut phase,
            step,
            control,
            limits,
            Instant::now() + phase_timeout,
            Stage::AfterChallenge,
        )
        .await?;
        match confirm {
            Message::Ping { nonce } if nonce == issued.issue.generation.get() => {}
            _ => return Err(HandshakeError::Protocol),
        }
        Ok(HostAdmission {
            admitted: AdmittedSession {
                session,
                generation: issued.issue.generation,
                current_generation: issued.current,
                negotiated,
                leases: Vec::new(),
                channel_binding: binding,
                expires_at,
                cancel: issued.token,
            },
            handle: issued.handle,
        })
    }
}

impl fmt::Debug for HostAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostAuthenticator")
            .field("config", &self.config)
            .field("datagrams", &self.datagrams)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------------
// Connector

/// The connector end: proves the device key and verifies the host admission against
/// the host key pinned at pairing.
pub struct ConnectorAuthenticator<K> {
    host: PublicKey,
    enrollment: EnrollmentId,
    signer: K,
    limits: Limits,
    config: HandshakeConfig,
    datagrams: bool,
}

/// A verified connector-side admission: bind `admitted` on the same connection. The
/// trigger cancels the session; dropping it does too.
#[derive(Debug)]
pub struct ConnectorAdmission {
    pub admitted: AdmittedSession,
    pub cancel: CancelTrigger,
}

impl<K: DeviceSigner> ConnectorAuthenticator<K> {
    pub fn new(
        host: PublicKey,
        enrollment: EnrollmentId,
        signer: K,
        limits: Limits,
        config: HandshakeConfig,
        datagrams: bool,
    ) -> Self {
        Self {
            host,
            enrollment,
            signer,
            limits,
            config,
            datagrams,
        }
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Run the connector side on `control`. Every call signs a fresh challenge; nothing
    /// from an earlier attempt is reused.
    pub async fn connect<B, S>(
        &self,
        binder: &B,
        control: &mut S,
    ) -> Result<ConnectorAdmission, HandshakeError>
    where
        B: ChannelBinder + ?Sized,
        S: AsyncRead + AsyncWrite + Unpin + ?Sized,
    {
        match self.run(binder, control).await {
            Ok(admission) => Ok(admission),
            Err(error) => {
                send_close(control, error, &self.limits).await;
                Err(error)
            }
        }
    }

    async fn run<B, S>(
        &self,
        binder: &B,
        control: &mut S,
    ) -> Result<ConnectorAdmission, HandshakeError>
    where
        B: ChannelBinder + ?Sized,
        S: AsyncRead + AsyncWrite + Unpin + ?Sized,
    {
        let limits = &self.limits;
        let phase_timeout = self.config.phase_timeout();
        let step = ConnectorPhase::step;
        let mut phase = ConnectorPhase::AwaitChallenge;
        let transport = binder.transport();
        let offer = Capabilities::new(transport, self.datagrams && transport == Transport::Quic)
            .map_err(|_| HandshakeError::Internal)?;

        send(
            control,
            &Message::Hello {
                capabilities: offer,
            },
            limits,
            Instant::now() + phase_timeout,
            Stage::BeforeChallenge,
        )
        .await?;
        let challenge = receive(
            &mut phase,
            step,
            control,
            limits,
            Instant::now() + phase_timeout,
            Stage::BeforeChallenge,
        )
        .await?;
        let Message::Challenge {
            session,
            nonce,
            expires_in_ms,
        } = challenge
        else {
            return Err(HandshakeError::Protocol);
        };
        let binding = binder
            .channel_binding(session)
            .ok_or(HandshakeError::Internal)?;
        let max_streams = stream_cap(transport, limits)?;
        let max_datagram_bytes = if offer.datagrams() {
            limits.max_datagram_bytes()
        } else {
            0
        };
        let device = self.signer.device_key();
        let transcript = Transcript {
            host: self.host.clone(),
            device: device.clone(),
            enrollment: self.enrollment,
            session,
            nonce: nonce.0,
            binding,
            transport,
            offer_datagrams: offer.datagrams(),
            connector_max_streams: max_streams,
            connector_max_datagram_bytes: max_datagram_bytes,
            challenge_ms: expires_in_ms,
        };
        let signature = self.signer.sign_proof(&device_proof_message(&transcript));
        let mut device_bytes = vec![0u8; crate::identity::PUBLIC_KEY_LEN];
        device_bytes.copy_from_slice(device.as_bytes());
        let device_box: Box<[u8; crate::identity::PUBLIC_KEY_LEN]> = device_bytes
            .into_boxed_slice()
            .try_into()
            .expect("fixed public key length");
        send(
            control,
            &Message::Authenticate {
                enrollment: Opaque(*self.enrollment.as_bytes()),
                device_key: crate::transport::OpaqueBox(device_box),
                max_streams,
                max_datagram_bytes,
                signature: crate::transport::OpaqueBox(signature.into_bytes()),
            },
            limits,
            Instant::now() + phase_timeout,
            Stage::AfterChallenge,
        )
        .await?;

        let ack = receive(
            &mut phase,
            step,
            control,
            limits,
            Instant::now() + phase_timeout,
            Stage::AfterChallenge,
        )
        .await?;
        let Message::HelloAck {
            capabilities,
            max_streams: streams,
            max_datagram_bytes: datagram_bytes,
        } = ack
        else {
            return Err(HandshakeError::Protocol);
        };
        if streams > max_streams {
            return Err(HandshakeError::Protocol);
        }
        let negotiated = offer
            .bind_ack(&capabilities, limits, streams, datagram_bytes)
            .map_err(|_| HandshakeError::Protocol)?;

        let admission = receive(
            &mut phase,
            step,
            control,
            limits,
            Instant::now() + phase_timeout,
            Stage::AfterChallenge,
        )
        .await?;
        let received_at = std::time::Instant::now();
        let Message::Admission {
            session: admitted_session,
            generation,
            expires_in_ms: admission_ms,
            signature,
        } = admission
        else {
            return Err(HandshakeError::Protocol);
        };
        if admitted_session != session {
            return Err(HandshakeError::Protocol);
        }
        let terms = AdmissionTerms {
            generation,
            datagrams: negotiated.udp_available(),
            max_streams: streams,
            max_datagram_bytes: datagram_bytes,
            admission_ms,
        };
        let admission_sig = crate::identity::Signature::from_slice(signature.0.as_slice())
            .map_err(|_| HandshakeError::AuthenticationFailed)?;
        let signed_by_host = self
            .host
            .verify(&admission_message(&transcript, &terms), &admission_sig);
        if !signed_by_host {
            return Err(HandshakeError::AuthenticationFailed);
        }
        // Confirm the verified admission; the host installs the session only then.
        send(
            control,
            &Message::Ping {
                nonce: generation.get(),
            },
            limits,
            Instant::now() + phase_timeout,
            Stage::AfterChallenge,
        )
        .await?;
        let (cancel, token) = cancel_pair();
        Ok(ConnectorAdmission {
            admitted: AdmittedSession {
                session,
                generation,
                current_generation: CurrentGeneration::new(generation),
                negotiated,
                leases: Vec::new(),
                channel_binding: binding,
                expires_at: received_at + Duration::from_millis(u64::from(admission_ms)),
                cancel: token,
            },
            cancel,
        })
    }
}

impl<K> fmt::Debug for ConnectorAuthenticator<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectorAuthenticator")
            .field("enrollment", &self.enrollment)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}
