//! One datagram reader per session, one bounded return queue per authorized port.
use super::listener::{Routes, Runtime, lease_seconds};
use crate::{
    policy::{Destination, PublicBinding, RequestId},
    quic::{QuicError, cancel_pair},
    routes::lease_ended,
    session::SessionHandle,
    stream::ReliableSession,
    udp::{
        RateWindow,
        wire::{HEADER, IDLE, Key, MAX, PEERS, RATE},
    },
};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    num::{NonZeroU16, NonZeroU64},
    sync::{Arc, Mutex, Weak},
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    time::Instant,
};

struct Return {
    owner: Weak<SessionHandle>,
    tx: mpsc::Sender<Vec<u8>>,
}

#[derive(Default)]
pub(super) struct Hub(Mutex<HashMap<RequestId, Weak<Return>>>);

impl Hub {
    pub(super) async fn receive(
        &self,
        session: &impl ReliableSession,
        handle: &Arc<SessionHandle>,
    ) {
        let Some(channel) = session.datagrams() else {
            return std::future::pending().await;
        };
        let mut rate = RateWindow::default();
        loop {
            let bytes = match channel.recv_datagram().await {
                Ok(data) => data,
                Err(QuicError::DatagramTimeout) => continue,
                Err(_) => return,
            };
            if !handle.is_current() {
                return;
            }
            if !rate.take(Instant::now(), RATE) {
                continue;
            }
            let Some((key, _)) = Key::parse(&bytes) else {
                continue;
            };
            let target = self
                .0
                .lock()
                .ok()
                .and_then(|map| map.get(&key.request)?.upgrade());
            if let Some(target) = target
                && target.owner.ptr_eq(&Arc::downgrade(handle))
            {
                let _ = target.tx.try_send(bytes);
            }
        }
    }
}

impl<S: ReliableSession + 'static> Runtime<S> {
    pub(super) async fn start_udp(
        &self,
        id: RequestId,
        port: NonZeroU16,
        local: NonZeroU16,
        routes: &mut Routes,
    ) -> Option<u64> {
        self.session.datagrams()?;
        if !routes.can_attach(&id) || port.get() < 1024 || local == port {
            return None;
        }
        let auth = self
            .check(move |store, h, now| {
                let auth = store.authorization(&id, now).ok()?;
                if auth.enrollment() != h.enrollment()
                    || auth.public() != &PublicBinding::Udp(port)
                    || auth.destination()
                        != &Destination::Udp((Ipv4Addr::LOCALHOST, local.get()).into())
                {
                    return None;
                }
                Some(auth)
            })
            .await?;
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, port.get()))
            .await
            .ok()?;
        let started = Instant::now();
        let (auth, seconds) = self
            .check(move |store, h, now| {
                store.reserve_runtime_route(&auth, h, now).ok()?;
                let reservation = store.activate_route(&auth, h, true, true, now).ok()?;
                let seconds = lease_seconds(&auth, &reservation, now);
                (seconds > 0).then_some((auth, seconds))
            })
            .await?;
        let (tx, mut rx) = mpsc::channel(16);
        let entry = Arc::new(Return {
            owner: Arc::downgrade(&self.handle),
            tx,
        });
        {
            let mut active = self.site.udp.0.lock().ok()?;
            active.retain(|_, r| r.strong_count() > 0);
            if !self.handle.is_current() {
                return None;
            }
            active.insert(id, Arc::downgrade(&entry));
        }
        let (cancel, mut token) = cancel_pair();
        let (deadline, expires) = watch::channel(started + std::time::Duration::from_secs(seconds));
        let activity = self
            .site
            .activity
            .track(&auth, &self.handle, &token, expires.clone());
        let runtime = self.clone();
        let decision = auth.clone();
        let task = tokio::spawn(async move {
            let _guard = (entry, activity);
            let Some(channel) = runtime.session.datagrams() else {
                return;
            };
            let forwarding = async {
                let mut peers =
                    HashMap::<SocketAddr, (NonZeroU64, Instant, super::metrics::Association)>::new(
                    );
                let mut rate = RateWindow::default();
                let mut buf = [0; MAX - HEADER + 1];
                let mut check = tokio::time::interval(std::time::Duration::from_millis(500));
                loop {
                    tokio::select! {
                        biased;
                        _ = check.tick() => {
                            peers.retain(|_, (_, last, _)| last.elapsed() < IDLE);
                            if !runtime.current(&decision).await {return;}
                        },
                        packet=rx.recv()=>{
                            let Some(packet)=packet else {return;};
                            let Some((key,body))=Key::parse(&packet) else {continue;};
                            if key.request!=id || key.port!=port {continue;}
                            let Some(address)=peers.iter().find_map(|(addr,(peer,last,_))| (*peer==key.peer && last.elapsed()<IDLE).then_some(*addr)) else {continue;};
                            if !runtime.current(&decision).await {return;}
                            if let Ok(size) = socket.send_to(body,address).await { runtime.site.metrics.udp_forwarded(size); }
                        },
                        result=socket.recv_from(&mut buf)=>{
                            let Ok((size,addr))=result else {return;};
                            if size>MAX-HEADER || !rate.take(Instant::now(),RATE) { runtime.site.metrics.udp_limit(); continue; }
                            peers.retain(|_,(_,last,_)|last.elapsed()<IDLE);
                            if !peers.contains_key(&addr) {
                                if peers.len()>=PEERS {runtime.site.metrics.udp_limit(); continue;}
                                let Ok(raw)=getrandom::u64() else {return;};
                                let Some(peer)=NonZeroU64::new(raw) else {continue;};
                                if peers.values().any(|(id,_,_)|*id==peer){continue;}
                                peers.insert(addr,(peer,Instant::now(),runtime.site.metrics.association()));
                            }
                            let Some((peer,last,_))=peers.get_mut(&addr) else {continue;};
                            *last=Instant::now();
                            let key=Key {request:id,port,peer:*peer};
                            if !runtime.current(&decision).await {return;}
                            if let Some(bytes) = key.packet(&buf[..size]) && channel.send_datagram(bytes).is_ok() { runtime.site.metrics.udp_forwarded(size); }
                        }
                    }
                }
            };
            tokio::select! {biased; _=token.cancelled()=>{}, _=lease_ended(expires)=>{}, _=forwarding=>{}}
        });
        routes.install(auth, Arc::new(cancel), deadline, task);
        Some(seconds)
    }
}
