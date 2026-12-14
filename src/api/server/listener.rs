//! An opt-in local TCP ingress. This never provisions or claims a Bunny public port.
use super::Management;
use crate::{
    policy::{Authorization, Destination, PublicBinding, RequestId},
    session::SessionHandle,
    store::Store,
    stream::ReliableSession,
};
use std::{
    num::NonZeroU16,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};

pub(super) struct Runtime<S: ReliableSession> {
    pub site: Arc<Management>,
    pub handle: Arc<SessionHandle>,
    pub session: Arc<S>,
}

impl<S: ReliableSession> Clone for Runtime<S> {
    fn clone(&self) -> Self {
        Self {
            site: self.site.clone(),
            handle: self.handle.clone(),
            session: self.session.clone(),
        }
    }
}

impl<S: ReliableSession + 'static> Runtime<S> {
    pub(super) async fn check<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Store, &SessionHandle, u64) -> Option<T> + Send + 'static,
    ) -> Option<T> {
        let db = self.site.database.store.clone();
        let handle = self.handle.clone();
        let capacity = self.site.route_jobs.clone().try_acquire_owned().ok()?;
        tokio::task::spawn_blocking(move || {
            let _guard = capacity;
            let mut store = db.lock().ok()?;
            let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
            if !handle.is_current() {
                return None;
            }
            f(&mut store, &handle, now)
        })
        .await
        .ok()
        .flatten()
    }

    pub async fn start(
        &self,
        id: RequestId,
        port: NonZeroU16,
        local: NonZeroU16,
        routes: &mut JoinSet<()>,
    ) -> Option<()> {
        if !self.site.tcp_loopback || routes.len() >= 16 || port.get() < 1024 || local == port {
            return None;
        }
        let auth = self
            .check(move |store, h, now| {
                let a = store.authorization(&id, now).ok()?;
                if a.enrollment() != h.enrollment()
                    || a.public() != &PublicBinding::Tcp(port)
                    || a.destination() != &Destination::Tcp(([127, 0, 0, 1], local.get()).into())
                    || a.persistent()
                {
                    return None;
                }
                Some(a)
            })
            .await?;
        let addr = (std::net::Ipv4Addr::LOCALHOST, port.get());
        let listener = TcpListener::bind(addr).await.ok()?;
        // Verify that this exact loopback listener receives the probe before activation.
        let probe = TcpStream::connect(addr).await.ok()?;
        let (incoming, peer) = listener.accept().await.ok()?;
        if probe.local_addr().ok()? != peer {
            return None;
        }
        drop((probe, incoming));
        let auth = self
            .check(move |store, h, now| {
                store.reserve_route(&auth, h, now).ok()?;
                store.activate_route(&auth, h, true, true, now).ok()?;
                Some(auth)
            })
            .await?;
        if !self.handle.is_current() {
            return None;
        }
        let runtime = self.clone();
        routes.spawn(async move { runtime.listen(listener, auth, port).await });
        Some(())
    }

    pub(super) async fn current(&self, auth: &Authorization) -> bool {
        let a = auth.clone();
        self.check(move |store, h, now| store.dispatch_authorization(&a, h, now).ok())
            .await
            .is_some()
            && self.handle.is_current()
    }

    async fn listen(self, listener: TcpListener, auth: Authorization, port: NonZeroU16) {
        let mut flows = JoinSet::new();
        let mut interval = tokio::time::interval(Duration::from_millis(500));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
              biased;
              _=interval.tick()=>if !self.current(&auth).await{break;},
              _=flows.join_next(),if !flows.is_empty()=>{},
              accepted=listener.accept(),if flows.len()<16=>{
               let Ok((mut socket,_))=accepted else{break};
               if !self.current(&auth).await{break;}
               let runtime=self.clone();
               let decision=auth.clone();
               flows.spawn(async move{
                 if !runtime.handle.is_current(){return;}
                 let Ok(mut stream)=runtime.session.open().await else{return;};
                 if !runtime.current(&decision).await{return;}
                 let mut preamble=[0;22];
                 preamble[..4].copy_from_slice(b"BHT1");
                 preamble[4..20].copy_from_slice(decision.request().as_bytes());
                 preamble[20..].copy_from_slice(&port.get().to_be_bytes());
                 if stream.write_all(&preamble).await.is_err(){return;}
                 let _=timeout(Duration::from_secs(60),tokio::io::copy_bidirectional(&mut socket,&mut stream)).await;
               });
              }
            }
        }
        drop(listener);
        flows.shutdown().await;
    }
}
