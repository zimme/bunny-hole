//! Connector-side admitted HTTP and TCP relay (C03).
//!
//! Host stream preamble: `BHT1` or `BHH1` + 16 raw RequestId bytes + u16 big-endian public port.
//! No host supplied bytes become a target address. The only origin is a loopback
//! port remembered from the local route command that produced the same request ID.
use crate::{
    policy::RequestId,
    quic::CancelToken,
    routes::lease_ended,
    stream::{ReliableSession, ReliableStream},
    tcp::{TcpTarget, forward_tcp},
    transport::CloseReason,
};
use std::{
    collections::HashMap,
    io,
    num::NonZeroU16,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    sync::{Semaphore, watch},
    task::JoinSet,
    time::{Instant, timeout},
};

const MAGIC: &[u8; 4] = b"BHT1";
const PREAMBLE_BYTES: usize = 22;
const MAX_REGISTRATIONS: usize = 64;
const MAX_CONNECTIONS: usize = 128;

const PREAMBLE_TIMEOUT: Duration = Duration::from_secs(3);
const FORWARD_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

struct Registration {
    local: NonZeroU16,
    public: NonZeroU16,
    hostname: Option<String>,
    udp: bool,
    expires: watch::Sender<Instant>,
    renew_at: Option<Instant>,
    cancel_trigger: crate::quic::CancelTrigger,
    cancel: CancelToken,
}
#[derive(Clone, Default)]
pub(crate) struct Registry(Arc<Mutex<HashMap<RequestId, Registration>>>);
impl Registry {
    pub fn remember(
        &self,
        id: RequestId,
        local: NonZeroU16,
        public: NonZeroU16,
        hostname: Option<String>,
    ) -> bool {
        self.remember_protocol(id, local, public, hostname, false)
    }

    pub fn remember_udp(&self, id: RequestId, local: NonZeroU16, public: NonZeroU16) -> bool {
        self.remember_protocol(id, local, public, None, true)
    }

    fn remember_protocol(
        &self,
        id: RequestId,
        local: NonZeroU16,
        public: NonZeroU16,
        hostname: Option<String>,
        udp: bool,
    ) -> bool {
        let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        entries.retain(|_, r| *r.expires.borrow() > now);
        if entries.contains_key(&id) || entries.len() >= MAX_REGISTRATIONS {
            return false;
        }
        let (cancel_trigger, cancel) = crate::quic::cancel_pair();
        let (expires, _) = watch::channel(now + Duration::from_secs(3));
        entries.insert(
            id,
            Registration {
                local,
                public,
                hostname,
                udp,
                expires,
                renew_at: None,
                cancel_trigger,
                cancel,
            },
        );
        true
    }
    pub fn renew(&self, id: &RequestId, started: Instant, seconds: u64) -> bool {
        if !(1..=crate::routes::LEASE_SECONDS).contains(&seconds) {
            return false;
        }
        let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = entries.get_mut(id) else {
            return false;
        };
        let now = Instant::now();
        let expires = started + Duration::from_secs(seconds);
        if now >= *entry.expires.borrow() || now >= expires {
            return false;
        }
        entry.expires.send_replace(expires);
        entry.renew_at = Some(now + expires.duration_since(now) / 3);
        true
    }

    pub fn due(&self, now: Instant) -> Vec<RequestId> {
        let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, r| *r.expires.borrow() > now);
        entries
            .iter()
            .filter_map(|(id, r)| r.renew_at.is_some_and(|at| at <= now).then_some(*id))
            .collect()
    }

    pub fn is_active(&self, id: &RequestId) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .is_some_and(|entry| {
                entry.renew_at.is_some() && *entry.expires.borrow() > Instant::now()
            })
    }

    pub fn forget(&self, id: &RequestId) {
        if let Some(entry) = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id)
        {
            cancel_registration(entry, CloseReason::Cancelled);
        }
    }
    fn target(
        &self,
        id: RequestId,
        public: NonZeroU16,
        http: bool,
        now: Instant,
    ) -> Result<
        (
            NonZeroU16,
            watch::Receiver<Instant>,
            CancelToken,
            Option<String>,
        ),
        CloseReason,
    > {
        let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = entries.get(&id) else {
            return Err(CloseReason::ProtocolError);
        };
        if *entry.expires.borrow() <= now {
            if let Some(expired) = entries.remove(&id) {
                cancel_registration(expired, CloseReason::Timeout);
            }
            return Err(CloseReason::Timeout);
        }
        if entry.udp || entry.hostname.is_some() != http {
            return Err(CloseReason::ProtocolError);
        }
        if entry.public != public {
            return Err(CloseReason::ProtocolError);
        }
        Ok((
            entry.local,
            entry.expires.subscribe(),
            entry.cancel.clone(),
            entry.hostname.clone(),
        ))
    }

    pub fn udp_target(
        &self,
        id: RequestId,
        public: NonZeroU16,
        now: Instant,
    ) -> Option<(NonZeroU16, watch::Receiver<Instant>, CancelToken)> {
        let entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = entries.get(&id)?;
        (entry.udp && entry.public == public && now < *entry.expires.borrow())
            .then(|| (entry.local, entry.expires.subscribe(), entry.cancel.clone()))
    }

    pub(crate) fn cancel_all(&self, reason: CloseReason) {
        let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        for (_, entry) in entries.drain() {
            cancel_registration(entry, reason);
        }
    }
}

fn cancel_registration(entry: Registration, reason: CloseReason) {
    entry.cancel_trigger.cancel(reason);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Preamble {
    http: bool,
    request: RequestId,
    public: NonZeroU16,
}
fn parse_preamble(bytes: [u8; PREAMBLE_BYTES]) -> io::Result<Preamble> {
    let http = &bytes[..4] == b"BHH1";
    if !http && &bytes[..4] != MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad relay preamble",
        ));
    }
    let mut id = [0; 16];
    id.copy_from_slice(&bytes[4..20]);
    let request = RequestId::from_bytes(id);
    let port = u16::from_be_bytes([bytes[20], bytes[21]]);
    let public = NonZeroU16::new(port)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "zero public port"))?;
    if http && port != 80 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Preamble {
        request,
        public,
        http,
    })
}

async fn read_preamble<S: ReliableStream>(stream: &mut S) -> io::Result<Preamble> {
    let mut bytes = [0; PREAMBLE_BYTES];
    timeout(PREAMBLE_TIMEOUT, stream.read_exact(&mut bytes))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "relay preamble timeout"))??;
    parse_preamble(bytes)
}

async fn dispatch<S: ReliableStream>(
    mut stream: S,
    registry: &Registry,
    session_cancel: &mut CancelToken,
) {
    let preamble = tokio::select! {
        reason = session_cancel.cancelled() => { stream.reset(reason); return; }
        result = read_preamble(&mut stream) => match result { Ok(p) => p, Err(_) => { stream.reset(CloseReason::ProtocolError); return; } },
    };
    let (local, expires, mut route_cancel, hostname) = match registry.target(
        preamble.request,
        preamble.public,
        preamble.http,
        Instant::now(),
    ) {
        Ok(target) => target,
        Err(reason) => {
            stream.reset(reason);
            return;
        }
    };
    // The timer bounds both connecting and forwarding. The separate
    // constructor must hard-code IPv4 loopback; no host field can influence the address.
    let token = route_cancel.clone();
    let forwarding = async move {
        if let Some(host) = hostname {
            use crate::http_bridge::{HttpRoute, OriginScheme, bridge_http1};
            let Ok(route) = HttpRoute::new(&host, OriginScheme::Http, "127.0.0.1", local.get())
            else {
                return;
            };
            let _ = bridge_http1(
                stream,
                route.with_websocket(true),
                move |_| {
                    tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, local.get()))
                },
                Default::default(),
                token,
            )
            .await;
        } else {
            let target = TcpTarget::from_connector_local_port(local);
            let _ = forward_tcp(stream, target, FORWARD_IDLE_TIMEOUT, token).await;
        }
    };
    tokio::select! {
        biased;
        reason = session_cancel.cancelled() => { let _ = reason; /* dropping forwarding resets stream */ }
        reason = route_cancel.cancelled() => { let _ = reason; }
        _ = lease_ended(expires) => {}
        _ = forwarding => {}
    }
}

/// Owns every host-opened stream for one admitted session. On session loss, all
/// workers are aborted/dropped before returning; dropping an unfinished ReliableStream
/// resets it. A route release/expiry cancels its own worker through its registration.
pub(crate) async fn serve<S: ReliableSession>(
    session: &S,
    registry: Registry,
    mut session_cancel: CancelToken,
) {
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            reason = session_cancel.cancelled() => {
                registry.cancel_all(reason);
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                return;
            }
            result = session.accept() => match result {
                Ok(stream) => {
                    let Ok(permit) = limit.clone().try_acquire_owned() else { drop(stream); continue; };
                    let registry = registry.clone();
                    let mut worker_cancel = session_cancel.clone();
                    tasks.spawn(async move { let _permit = permit; dispatch(stream, &registry, &mut worker_cancel).await; });
                }
                Err(_) => {
                    registry.cancel_all(CloseReason::Unavailable);
                    tasks.abort_all();
                    while tasks.join_next().await.is_some() {}
                    return;
                }
            },
            _ = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preamble_requires_magic_and_a_nonzero_binding() {
        let mut bytes = [0; PREAMBLE_BYTES];
        bytes[..4].copy_from_slice(MAGIC);
        assert!(parse_preamble(bytes).is_err());
        bytes[21] = 1;
        assert_eq!(parse_preamble(bytes).unwrap().public.get(), 1);
        bytes[..4].copy_from_slice(b"BHH1");
        assert!(parse_preamble(bytes).is_err());
        bytes[21] = 80;
        assert!(parse_preamble(bytes).unwrap().http);
        bytes[0] = 0;
        assert!(parse_preamble(bytes).is_err());
    }
    #[tokio::test(start_paused = true)]
    async fn renewal_extends_an_existing_stream_and_never_resurrects_it() {
        let registry = Registry::default();
        let id = RequestId::from_bytes([12; 16]);
        let local = NonZeroU16::new(22).unwrap();
        let public = NonZeroU16::new(3100).unwrap();
        assert!(registry.remember(id, local, public, None));
        let start = Instant::now();
        assert!(registry.renew(&id, start, 60));
        let (_, expires, _, _) = registry.target(id, public, false, start).unwrap();
        let stream = tokio::spawn(lease_ended(expires));
        tokio::time::advance(Duration::from_secs(20)).await;
        assert_eq!(registry.due(Instant::now()), [id]);
        assert!(registry.renew(&id, Instant::now(), 60));
        tokio::time::advance(Duration::from_secs(41)).await;
        assert!(!stream.is_finished());
        assert!(registry.is_active(&id));
        tokio::time::advance(Duration::from_secs(19)).await;
        stream.await.unwrap();
        assert!(!registry.is_active(&id));
        assert!(!registry.renew(&id, Instant::now(), 60));
    }

    #[test]
    fn tcp_origin_is_fixed_by_the_local_request() {
        let registry = Registry::default();
        let id = RequestId::from_bytes([7; 16]);
        let local = NonZeroU16::new(22).unwrap();
        let public = NonZeroU16::new(3100).unwrap();
        assert!(registry.remember(id, local, public, None));
        assert!(!registry.remember(id, public, local, None));
        let (target, expires, cancel, _) =
            registry.target(id, public, false, Instant::now()).unwrap();
        assert_eq!(target, local);
        assert!(registry.target(id, public, true, Instant::now()).is_err());
        assert!(registry.target(id, local, false, Instant::now()).is_err());
        assert!(
            registry
                .target(id, public, false, *expires.borrow())
                .is_err()
        );
        assert!(cancel.is_cancelled());
        assert!(registry.remember(id, local, public, None));
        registry.forget(&id);
        assert!(registry.target(id, public, false, Instant::now()).is_err());
    }
}
