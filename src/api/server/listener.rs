//! An opt-in local TCP ingress. This never provisions or claims a Bunny public port.
use super::Management;
use crate::{
    policy::{Authorization, Destination, PublicBinding, RequestId},
    quic::{CancelToken, CancelTrigger, cancel_pair},
    routes::{LEASE_SECONDS, Reservation, lease_ended},
    session::SessionHandle,
    store::Store,
    stream::ReliableSession,
    transport::CloseReason,
};
use std::{
    collections::HashMap,
    num::NonZeroU16,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::AsyncWriteExt,
    net::TcpListener,
    sync::watch,
    task::{JoinHandle, JoinSet},
    time::Instant,
};

const ROUTE_LIMIT: usize = 16;

pub(super) fn lease_seconds(auth: &Authorization, reservation: &Reservation, now: u64) -> u64 {
    reservation
        .lease_expires_at
        .unwrap_or(auth.expires_at())
        .saturating_sub(now)
        .min(LEASE_SECONDS)
}

// One owner per authenticated command loop. Cancellation precedes waiting for
// the worker so no new stream can race a successful release.
#[derive(Default)]
pub(super) struct Routes(HashMap<RequestId, RouteWorker>);

struct RouteWorker {
    authorization: Authorization,
    cancel: Arc<CancelTrigger>,
    deadline: watch::Sender<Instant>,
    task: JoinHandle<()>,
}

impl Routes {
    pub fn can_attach(&mut self, id: &RequestId) -> bool {
        self.0.retain(|_, route| !route.task.is_finished());
        self.0.len() < ROUTE_LIMIT && !self.0.contains_key(id)
    }

    pub fn install(
        &mut self,
        authorization: Authorization,
        cancel: Arc<CancelTrigger>,
        deadline: watch::Sender<Instant>,
        task: JoinHandle<()>,
    ) {
        super::record(super::Event::RouteInstalled);
        self.0.insert(
            *authorization.request(),
            RouteWorker {
                authorization,
                cancel,
                deadline,
                task,
            },
        );
    }

    pub async fn renew<S: ReliableSession + 'static>(
        &self,
        id: &RequestId,
        runtime: &Runtime<S>,
    ) -> Option<u64> {
        let route = self.0.get(id)?;
        let started = Instant::now();
        if route.task.is_finished() || started >= *route.deadline.borrow() {
            return None;
        }
        let auth = route.authorization.clone();
        let seconds = runtime
            .check(move |store, handle, now| {
                let reservation = store.renew_route(&auth, handle, now).ok()?;
                Some(lease_seconds(&auth, &reservation, now))
            })
            .await?;
        let expires = started + Duration::from_secs(seconds);
        if seconds == 0 || route.task.is_finished() {
            return None;
        }
        route
            .deadline
            .send_if_modified(|previous| {
                if Instant::now() >= *previous || Instant::now() >= expires {
                    return false;
                }
                *previous = expires;
                true
            })
            .then_some(seconds)
    }

    pub fn active(&self, id: &RequestId) -> Option<(&PublicBinding, u64)> {
        let route = self.0.get(id)?;
        let seconds = route
            .deadline
            .borrow()
            .saturating_duration_since(Instant::now())
            .as_secs();
        (!route.task.is_finished() && seconds > 0)
            .then_some((route.authorization.public(), seconds))
    }

    pub async fn stop(&mut self, id: &RequestId) {
        if let Some(worker) = self.0.remove(id) {
            worker.cancel.cancel(CloseReason::RouteGone);
            let _ = worker.task.await;
            super::record(super::Event::RouteStopped);
        }
    }

    pub async fn shutdown(&mut self, reason: CloseReason) {
        for worker in self.0.values() {
            worker.cancel.cancel(reason);
        }
        for (_, worker) in self.0.drain() {
            let _ = worker.task.await;
        }
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        for worker in self.0.values() {
            worker.cancel.cancel(CloseReason::Cancelled);
            worker.task.abort();
        }
    }
}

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
        routes: &mut Routes,
    ) -> Option<u64> {
        if !self.site.tcp_loopback || !routes.can_attach(&id) || port.get() < 1024 || local == port
        {
            return None;
        }
        let auth = self
            .check(move |store, h, now| {
                let a = store.authorization(&id, now).ok()?;
                if a.enrollment() != h.enrollment()
                    || a.public() != &PublicBinding::Tcp(port)
                    || a.destination() != &Destination::Tcp(([127, 0, 0, 1], local.get()).into())
                {
                    return None;
                }
                Some(a)
            })
            .await?;
        let addr = (std::net::Ipv4Addr::LOCALHOST, port.get());
        let listener = TcpListener::bind(addr).await.ok()?;
        // A successful bind owns the exact loopback address. Probing by
        // accept would race real viewers between bind and activation.
        let started = Instant::now();
        let (auth, seconds) = self
            .check(move |store, h, now| {
                store.reserve_runtime_route(&auth, h, now).ok()?;
                let reservation = store.activate_route(&auth, h, true, true, now).ok()?;
                Some((auth.clone(), lease_seconds(&auth, &reservation, now)))
            })
            .await?;
        if seconds == 0 || !self.handle.is_current() {
            return None;
        }
        let runtime = self.clone();
        let (cancel, token) = cancel_pair();
        let (deadline, expires) = watch::channel(started + Duration::from_secs(seconds));
        let decision = auth.clone();
        let activity = self
            .site
            .activity
            .track(&auth, &self.handle, &token, expires.clone());
        let task = tokio::spawn(async move {
            let _activity = activity;
            runtime
                .listen(listener, decision, port, token, expires)
                .await;
        });
        routes.install(auth, Arc::new(cancel), deadline, task);
        Some(seconds)
    }

    pub(super) async fn current(&self, auth: &Authorization) -> bool {
        let a = auth.clone();
        self.check(move |store, h, now| store.dispatch_authorization(&a, h, now).ok())
            .await
            .is_some()
            && self.handle.is_current()
    }

    async fn listen(
        self,
        listener: TcpListener,
        auth: Authorization,
        port: NonZeroU16,
        mut cancel: CancelToken,
        expires: watch::Receiver<Instant>,
    ) {
        let mut flows = JoinSet::new();
        let mut interval = tokio::time::interval(Duration::from_millis(500));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let deadline = lease_ended(expires);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = &mut deadline => break,
                _ = interval.tick() => {
                    let current = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => false,
                        _ = &mut deadline => false,
                        value = self.current(&auth) => value,
                    };
                    if !current { break; }
                },
                _ = flows.join_next(), if !flows.is_empty() => {},
                accepted = listener.accept(), if flows.len() < 16 => {
                    let Ok((mut socket, _)) = accepted else { break };
                    let runtime = self.clone();
                    let decision = auth.clone();
                    let mut cancelled = cancel.clone();
                    flows.spawn(async move {
                        let forward = async {
                            if !runtime.current(&decision).await { return; }
                            let Ok(mut stream) = runtime.session.open().await else { return };
                            if !runtime.current(&decision).await { return; }
                            let mut preamble = [0; 22];
                            preamble[..4].copy_from_slice(b"BHT1");
                            preamble[4..20].copy_from_slice(decision.request().as_bytes());
                            preamble[20..].copy_from_slice(&port.get().to_be_bytes());
                            if stream.write_all(&preamble).await.is_err() { return; }
                            // The connector owns the idle deadline. The route
                            // owner bounds this copy by cancellation or expiry.
                            if let Ok((received, sent)) = tokio::io::copy_bidirectional(&mut socket, &mut stream).await {
                                runtime.site.metrics.tcp_completed(received, sent);
                            }
                        };
                        tokio::select! {
                            biased;
                            _ = cancelled.cancelled() => {},
                            _ = forward => {},
                        }
                    });
                }
            }
        }
        drop(listener);
        flows.shutdown().await;
    }
}
