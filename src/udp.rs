//! Bounded UDP forwarding over negotiated QUIC datagrams (R06).
//!
//! An association is created only after the session actor admitted its
//! `AssociationOpen` against the current context and the caller rechecked the A06
//! authorization at the effect boundary. Its target is derived from that immutable
//! authorization. The bridge is session scoped; the QUIC association identifier is
//! never treated as identity or as permission to select a route or destination.

use crate::policy::{Authorization, Destination, PublicBinding};
use crate::quic::{CancelToken, QuicSession};
use crate::transport::{AssociationId, CloseReason, Dispatch, Generation, SessionId};
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until};

const ASSOCIATION_HEADER: usize = 8;
const QUEUE_DATAGRAMS: usize = 16;

/// A UDP destination derived from one current A06 authorization.
pub struct UdpTarget {
    address: SocketAddr,
}

impl std::fmt::Debug for UdpTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UdpTarget([redacted])")
    }
}

impl UdpTarget {
    pub fn from_authorization(authorization: &Authorization, now: u64) -> Result<Self, UdpError> {
        if authorization.expires_at() <= now {
            return Err(UdpError::LeaseExpired);
        }
        match (authorization.public(), authorization.destination()) {
            (PublicBinding::Udp(_), Destination::Udp(address)) => Ok(Self { address: *address }),
            _ => Err(UdpError::NotUdpLease),
        }
    }
}

/// QUIC datagram output. Implementations must preserve datagram boundaries and return
/// an error when the peer closes or the transport's bounded send queue is full.
pub trait DatagramSender: Send + Sync + 'static {
    fn send<'a>(
        &'a self,
        datagram: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<(), UdpError>> + Send + 'a>>;
}

impl DatagramSender for QuicSession {
    fn send<'a>(
        &'a self,
        datagram: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<(), UdpError>> + Send + 'a>> {
        Box::pin(async move {
            self.send_datagram(datagram)
                .map_err(|_| UdpError::Transport)
        })
    }
}

/// Errors are deliberately value free: they never contain peer bytes or addresses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UdpError {
    NotUdpLease,
    LeaseExpired,
    Unavailable,
    StaleGeneration,
    DuplicateAssociation,
    AssociationLimit,
    UnknownAssociation,
    MalformedDatagram,
    DatagramTooLarge,
    RateLimited,
    Cancelled(CloseReason),
    Transport,
    Socket,
    Worker,
}

impl std::fmt::Display for UdpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotUdpLease => "route is not an authorized UDP lease",
            Self::LeaseExpired => "UDP lease expired",
            Self::Unavailable => "UDP unavailable without negotiated QUIC datagrams",
            Self::StaleGeneration => "UDP association belongs to a stale session generation",
            Self::DuplicateAssociation => "UDP association identifier was already used",
            Self::AssociationLimit => "UDP association limit reached",
            Self::UnknownAssociation => "unknown UDP association",
            Self::MalformedDatagram => "malformed UDP datagram",
            Self::DatagramTooLarge => "UDP datagram exceeds the negotiated limit",
            Self::RateLimited => "UDP datagram rate limit reached",
            Self::Cancelled(_) => "UDP association cancelled",
            Self::Transport => "QUIC datagram transport unavailable",
            Self::Socket => "UDP target unavailable",
            Self::Worker => "UDP association worker failed",
        })
    }
}

impl std::error::Error for UdpError {}

struct Association {
    dispatch: Dispatch,
    tx: mpsc::Sender<Vec<u8>>,
    task: Option<JoinHandle<()>>,
    rate: RateWindow,
}

impl Drop for Association {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

struct WorkerConfig {
    id: AssociationId,
    max_bytes: usize,
    rate_cap: u32,
    idle: Duration,
}

#[derive(Default)]
pub(crate) struct RateWindow {
    started: Option<Instant>,
    count: u32,
}

impl RateWindow {
    pub(crate) fn take(&mut self, now: Instant, cap: u32) -> bool {
        if self
            .started
            .is_none_or(|start| now.duration_since(start) >= Duration::from_secs(1))
        {
            self.started = Some(now);
            self.count = 0;
        }
        if self.count >= cap {
            return false;
        }
        self.count += 1;
        true
    }
}

/// Session-owned datagram association table. Construct one per admitted QUIC session;
/// dropping the session token, revoking a route token, or calling `shutdown` closes all
/// connected target sockets. The connected socket filters return packets to the exact
/// authorized target.
pub struct UdpBridge {
    session: SessionId,
    generation: Generation,
    max_datagram_bytes: usize,
    max_datagrams_per_second: u32,
    max_associations: usize,
    idle_timeout: Duration,
    cancel: CancelToken,
    sender: Arc<dyn DatagramSender>,
    associations: Arc<Mutex<HashMap<AssociationId, Association>>>,
    last_id: Mutex<Option<AssociationId>>,
}

impl UdpBridge {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        session: SessionId,
        generation: Generation,
        datagrams_negotiated: bool,
        max_datagram_bytes: u32,
        max_datagrams_per_second: u32,
        max_associations: u32,
        idle_timeout: Duration,
        cancel: CancelToken,
        sender: Arc<dyn DatagramSender>,
    ) -> Result<Self, UdpError> {
        if !datagrams_negotiated {
            return Err(UdpError::Unavailable);
        }
        if max_datagram_bytes as usize <= ASSOCIATION_HEADER
            || max_datagrams_per_second == 0
            || max_associations == 0
            || idle_timeout.is_zero()
        {
            return Err(UdpError::Unavailable);
        }
        Ok(Self {
            session,
            generation,
            max_datagram_bytes: max_datagram_bytes as usize,
            max_datagrams_per_second,
            max_associations: max_associations as usize,
            idle_timeout,
            cancel,
            sender,
            associations: Arc::new(Mutex::new(HashMap::new())),
            last_id: Mutex::new(None),
        })
    }

    pub fn session(&self) -> SessionId {
        self.session
    }

    pub fn generation(&self) -> Generation {
        self.generation
    }

    pub async fn open(
        &self,
        id: AssociationId,
        dispatch: Dispatch,
        target: UdpTarget,
        route_cancel: CancelToken,
    ) -> Result<(), UdpError> {
        if dispatch.generation != self.generation || self.cancel.is_cancelled() {
            return Err(UdpError::StaleGeneration);
        }
        let mut table = self.associations.lock().await;
        let mut last = self.last_id.lock().await;
        if last.is_some_and(|previous| id <= previous) {
            return Err(UdpError::DuplicateAssociation);
        }
        let finished: Vec<_> = table
            .iter()
            .filter_map(|(id, association)| {
                association
                    .task
                    .as_ref()
                    .is_some_and(JoinHandle::is_finished)
                    .then_some(*id)
            })
            .collect();
        for id in finished {
            table.remove(&id);
        }
        if table.len() >= self.max_associations {
            return Err(UdpError::AssociationLimit);
        }
        let bind_addr = if target.address.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind_addr)
            .await
            .map_err(|_| UdpError::Socket)?;
        socket
            .connect(target.address)
            .await
            .map_err(|_| UdpError::Socket)?;
        let (tx, rx) = mpsc::channel(QUEUE_DATAGRAMS);
        let sender = Arc::clone(&self.sender);
        let session_cancel = self.cancel.clone();
        let max_bytes = self.max_datagram_bytes;
        let rate = self.max_datagrams_per_second;
        let idle = self.idle_timeout;
        let associations: Weak<Mutex<HashMap<AssociationId, Association>>> =
            Arc::downgrade(&self.associations);
        if self.cancel.is_cancelled() || route_cancel.is_cancelled() {
            return Err(UdpError::Cancelled(
                self.cancel
                    .reason()
                    .or_else(|| route_cancel.reason())
                    .unwrap_or(CloseReason::Cancelled),
            ));
        }
        let task = tokio::spawn(async move {
            association_worker(
                socket,
                rx,
                sender,
                WorkerConfig {
                    id,
                    max_bytes,
                    rate_cap: rate,
                    idle,
                },
                session_cancel,
                route_cancel,
            )
            .await;
            if let Some(associations) = associations.upgrade() {
                associations.lock().await.remove(&id);
            }
        });
        table.insert(
            id,
            Association {
                dispatch,
                tx,
                task: Some(task),
                rate: RateWindow::default(),
            },
        );
        *last = Some(id);
        Ok(())
    }

    /// Accept one QUIC datagram, validate its association, and enqueue its payload.
    /// This method is called only after the transport has checked negotiated limits.
    pub async fn receive(&self, datagram: &[u8]) -> Result<(), UdpError> {
        if datagram.len() < ASSOCIATION_HEADER {
            return Err(UdpError::MalformedDatagram);
        }
        if datagram.len() > self.max_datagram_bytes {
            return Err(UdpError::DatagramTooLarge);
        }
        if self.cancel.is_cancelled() {
            return Err(UdpError::Cancelled(
                self.cancel.reason().unwrap_or(CloseReason::Cancelled),
            ));
        }
        let raw_id = u64::from_be_bytes(
            datagram[..ASSOCIATION_HEADER]
                .try_into()
                .map_err(|_| UdpError::MalformedDatagram)?,
        );
        let id = AssociationId::new(raw_id).map_err(|_| UdpError::MalformedDatagram)?;
        let payload = datagram.len() - ASSOCIATION_HEADER;
        if payload > self.max_datagram_bytes - ASSOCIATION_HEADER {
            return Err(UdpError::DatagramTooLarge);
        }
        let mut table = self.associations.lock().await;
        let association = table.get_mut(&id).ok_or(UdpError::UnknownAssociation)?;
        if association.dispatch.generation != self.generation {
            return Err(UdpError::StaleGeneration);
        }
        if !association
            .rate
            .take(Instant::now(), self.max_datagrams_per_second)
        {
            return Err(UdpError::RateLimited);
        }
        association
            .tx
            .try_send(datagram[ASSOCIATION_HEADER..].to_vec())
            .map_err(|_| UdpError::RateLimited)
    }

    pub async fn close(&self, id: AssociationId) -> Result<(), UdpError> {
        if let Some(mut association) = self.associations.lock().await.remove(&id)
            && let Some(task) = association.task.take()
        {
            task.abort();
            let _ = task.await;
        }
        Ok(())
    }

    /// Await all association tasks and drop their sockets. Idempotent.
    pub async fn shutdown(&self) {
        let associations = std::mem::take(&mut *self.associations.lock().await);
        for (_, mut association) in associations {
            if let Some(task) = association.task.take() {
                task.abort();
                let _ = task.await;
            }
        }
    }

    pub async fn len(&self) -> usize {
        self.associations.lock().await.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.len().await == 0
    }
}

async fn association_worker(
    socket: UdpSocket,
    mut rx: mpsc::Receiver<Vec<u8>>,
    sender: Arc<dyn DatagramSender>,
    config: WorkerConfig,
    mut session_cancel: CancelToken,
    mut route_cancel: CancelToken,
) {
    let WorkerConfig {
        id,
        max_bytes,
        rate_cap,
        idle,
    } = config;
    let mut buf = vec![0; max_bytes.saturating_sub(ASSOCIATION_HEADER) + 1];
    let mut deadline = Instant::now() + idle;
    let mut rate = RateWindow::default();
    loop {
        tokio::select! {
            reason = session_cancel.cancelled() => { let _ = reason; break; }
            reason = route_cancel.cancelled() => { let _ = reason; break; }
            _ = sleep_until(deadline) => break,
            packet = rx.recv() => {
                let Some(packet) = packet else { break; };
                if packet.len() > buf.len() || !rate.take(Instant::now(), rate_cap) { break; }
                if socket.send(&packet).await.is_err() { break; }
                deadline = Instant::now() + idle;
            }
            result = socket.recv(&mut buf) => {
                let Ok(size) = result else { break; };
                if size + ASSOCIATION_HEADER > max_bytes || !rate.take(Instant::now(), rate_cap) { break; }
                let mut out = Vec::with_capacity(ASSOCIATION_HEADER + size);
                out.extend_from_slice(&id.get().to_be_bytes());
                out.extend_from_slice(&buf[..size]);
                if sender.send(out).await.is_err() { break; }
                deadline = Instant::now() + idle;
            }
        }
    }
}

pub(crate) mod wire;
