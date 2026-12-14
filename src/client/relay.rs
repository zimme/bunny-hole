//! Connector-side admitted TCP relay (C03).
//!
//! Host stream preamble: `BHT1` + 16 raw RequestId bytes + u16 big-endian public port.
//! No host supplied bytes become a target address. The only origin is a loopback
//! port remembered from the local TcpV1 command that produced the same request ID.
use crate::{
    policy::RequestId,
    quic::CancelToken,
    stream::{ReliableSession, ReliableStream},
    tcp::{TcpTarget, forward_tcp},
    transport::CloseReason,
};
use std::{
    collections::HashMap,
    io,
    num::NonZeroU16,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};
use tokio::{io::AsyncReadExt, sync::Semaphore, task::JoinSet, time::timeout};

const MAGIC: &[u8; 4] = b"BHT1";
const PREAMBLE_BYTES: usize = 22;
const MAX_REGISTRATIONS: usize = 64;
const MAX_CONNECTIONS: usize = 128;

const PREAMBLE_TIMEOUT: Duration = Duration::from_secs(3);
const FORWARD_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

struct Registration {
    local: NonZeroU16,
    public: NonZeroU16,
    expires: Instant,
    cancel_trigger: crate::quic::CancelTrigger,
    cancel: CancelToken,
}
#[derive(Clone, Default)]
pub(crate) struct TcpRegistry(Arc<Mutex<HashMap<RequestId, Registration>>>);
impl TcpRegistry {
    pub fn remember(&self, id: RequestId, local: NonZeroU16, public: NonZeroU16) -> bool {
        let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        entries.retain(|_, r| r.expires > now);
        if entries.contains_key(&id) || entries.len() >= MAX_REGISTRATIONS {
            return false;
        }
        let (cancel_trigger, cancel) = crate::quic::cancel_pair();
        entries.insert(
            id,
            Registration {
                local,
                public,
                expires: now + Duration::from_secs(60),
                cancel_trigger,
                cancel,
            },
        );
        true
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
        now: Instant,
    ) -> Result<(NonZeroU16, Instant, CancelToken), CloseReason> {
        let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = entries.get(&id) else {
            return Err(CloseReason::ProtocolError);
        };
        if entry.expires <= now {
            if let Some(expired) = entries.remove(&id) {
                cancel_registration(expired, CloseReason::Timeout);
            }
            return Err(CloseReason::Timeout);
        }
        if entry.public != public {
            return Err(CloseReason::ProtocolError);
        }
        Ok((entry.local, entry.expires, entry.cancel.clone()))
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
    request: RequestId,
    public: NonZeroU16,
}
fn parse_preamble(bytes: [u8; PREAMBLE_BYTES]) -> io::Result<Preamble> {
    if &bytes[..4] != MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad TCP relay preamble",
        ));
    }
    let mut id = [0; 16];
    id.copy_from_slice(&bytes[4..20]);
    let request = RequestId::from_bytes(id);
    let port = u16::from_be_bytes([bytes[20], bytes[21]]);
    let public = NonZeroU16::new(port)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "zero public port"))?;
    Ok(Preamble { request, public })
}

async fn read_preamble<S: ReliableStream>(stream: &mut S) -> io::Result<Preamble> {
    let mut bytes = [0; PREAMBLE_BYTES];
    timeout(PREAMBLE_TIMEOUT, stream.read_exact(&mut bytes))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP relay preamble timeout"))??;
    parse_preamble(bytes)
}

async fn dispatch<S: ReliableStream>(
    mut stream: S,
    registry: &TcpRegistry,
    session_cancel: &mut CancelToken,
) {
    let preamble = tokio::select! {
        reason = session_cancel.cancelled() => { stream.reset(reason); return; }
        result = read_preamble(&mut stream) => match result { Ok(p) => p, Err(_) => { stream.reset(CloseReason::ProtocolError); return; } },
    };
    let (local, expires, mut route_cancel) =
        match registry.target(preamble.request, preamble.public, Instant::now()) {
            Ok(target) => target,
            Err(reason) => {
                stream.reset(reason);
                return;
            }
        };
    // The timer bounds both connecting and forwarding. The separate
    // constructor must hard-code IPv4 loopback; no host field can influence the address.
    let target = TcpTarget::from_connector_local_port(local);
    let forwarding = forward_tcp(stream, target, FORWARD_IDLE_TIMEOUT, route_cancel.clone());
    tokio::select! {
        reason = session_cancel.cancelled() => { let _ = reason; /* dropping forwarding resets stream */ }
        reason = route_cancel.cancelled() => { let _ = reason; }
        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(expires)) => {}
        _ = forwarding => {}
    }
}

/// Owns every host-opened TCP stream for one admitted session. On session loss, all
/// workers are aborted/dropped before returning; dropping an unfinished ReliableStream
/// resets it. A route release/expiry cancels its own worker through its registration.
pub(crate) async fn serve<S: ReliableSession>(
    session: &S,
    registry: TcpRegistry,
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
        bytes[0] = 0;
        assert!(parse_preamble(bytes).is_err());
    }
    #[test]
    fn tcp_origin_is_fixed_by_the_local_request() {
        let registry = TcpRegistry::default();
        let id = RequestId::from_bytes([7; 16]);
        let local = NonZeroU16::new(22).unwrap();
        let public = NonZeroU16::new(3100).unwrap();
        assert!(registry.remember(id, local, public));
        assert!(!registry.remember(id, public, local));
        let (target, expires, cancel) = registry.target(id, public, Instant::now()).unwrap();
        assert_eq!(target, local);
        assert!(registry.target(id, local, Instant::now()).is_err());
        assert!(registry.target(id, public, expires).is_err());
        assert!(cancel.is_cancelled());
        assert!(registry.remember(id, local, public));
        registry.forget(&id);
        assert!(registry.target(id, public, Instant::now()).is_err());
    }
}
