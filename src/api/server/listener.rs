//! An opt-in TCP ingress. This never provisions or claims a Bunny public port.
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
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroU16,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::AsyncWriteExt,
    net::TcpListener,
    sync::{OwnedSemaphorePermit, TryAcquireError, watch},
    task::{JoinHandle, JoinSet},
    time::{Instant, timeout},
};

const ROUTE_LIMIT: usize = 16;
pub(super) const POLICY_CHECK_INTERVAL: Duration = Duration::from_millis(500);
const POLICY_FRESHNESS: Duration = Duration::from_secs(1);
const DISPATCH_CHECK_TIMEOUT: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DispatchState {
    Current,
    Busy,
    Denied,
}

pub(super) struct PolicyWatch(Instant);

impl PolicyWatch {
    pub fn new(now: Instant) -> Self {
        Self(now)
    }

    pub fn keep(&mut self, state: DispatchState, now: Instant) -> bool {
        match state {
            DispatchState::Current => {
                self.0 = now;
                true
            }
            DispatchState::Busy => now.duration_since(self.0) < POLICY_FRESHNESS,
            DispatchState::Denied => false,
        }
    }
}

pub(super) fn matches_attachment(
    stored: &Destination,
    request_destination: fn(SocketAddr) -> Destination,
    local: NonZeroU16,
    private_ip: Option<Ipv4Addr>,
) -> bool {
    let ip = match private_ip {
        Some(ip) if ip.is_private() => ip,
        Some(_) => return false,
        None => Ipv4Addr::LOCALHOST,
    };
    *stored == request_destination(SocketAddr::from((ip, local.get())))
}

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
        permit: OwnedSemaphorePermit,
    ) -> Option<u64> {
        let route = self.0.get(id)?;
        let started = Instant::now();
        if route.task.is_finished() || started >= *route.deadline.borrow() {
            return None;
        }
        let auth = route.authorization.clone();
        let seconds = runtime
            .check_with_permit(permit, move |store, handle, now| {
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
        let capacity = self.site.route_jobs.clone().try_acquire_owned().ok()?;
        self.check_with_permit(capacity, f).await
    }

    async fn check_with_permit<T: Send + 'static>(
        &self,
        capacity: OwnedSemaphorePermit,
        f: impl FnOnce(&mut Store, &SessionHandle, u64) -> Option<T> + Send + 'static,
    ) -> Option<T> {
        let db = self.site.database.store.clone();
        let handle = self.handle.clone();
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
        private_ip: Option<Ipv4Addr>,
        routes: &mut Routes,
    ) -> Option<u64> {
        let ip = self.site.tcp_exposure.address(port.get())?;
        if !routes.can_attach(&id) || port.get() < 1024 || local == port {
            return None;
        }
        let auth = self
            .check(move |store, h, now| {
                let a = store.authorization(&id, now).ok()?;
                if a.enrollment() != h.enrollment()
                    || a.public() != &PublicBinding::Tcp(port)
                    || !matches_attachment(a.destination(), Destination::Tcp, local, private_ip)
                {
                    return None;
                }
                Some(a)
            })
            .await?;
        let addr = (ip, port.get());
        let listener = TcpListener::bind(addr).await.ok()?;
        // A successful bind owns the configured address. Probing by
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
        self.dispatch_state(auth).await == DispatchState::Current
    }

    pub(super) async fn dispatch_state(&self, auth: &Authorization) -> DispatchState {
        use DispatchState::{Busy, Current, Denied};
        if !self.handle.is_current() {
            return Denied;
        }
        let capacity = match self.site.route_jobs.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(TryAcquireError::NoPermits) => return Busy,
            Err(TryAcquireError::Closed) => return Denied,
        };
        let auth = auth.clone();
        let check = self.check_with_permit(capacity, move |store, handle, now| {
            store.dispatch_authorization(&auth, handle, now).ok()
        });
        let result = timeout(DISPATCH_CHECK_TIMEOUT, check).await;
        if !self.handle.is_current() {
            return Denied;
        }
        match result {
            Ok(Some(_)) => Current,
            Ok(None) => Denied,
            Err(_) => Busy,
        }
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
        let mut policy = PolicyWatch::new(Instant::now());
        let mut interval = tokio::time::interval(POLICY_CHECK_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let deadline = lease_ended(expires);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = &mut deadline => break,
                _ = interval.tick() => {
                    let state = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => DispatchState::Denied,
                        _ = &mut deadline => DispatchState::Denied,
                        value = self.dispatch_state(&auth) => value,
                    };
                    if !policy.keep(state, Instant::now()) { break; }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attachment_matches_the_exact_granted_address_port_and_protocol() {
        let local = NonZeroU16::new(8080).unwrap();
        let private = Ipv4Addr::new(10, 12, 0, 21);
        let another = Ipv4Addr::new(10, 12, 0, 22);
        let address = SocketAddr::from((private, local.get()));
        let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, local.get()));
        for target in [
            Destination::Http as fn(SocketAddr) -> Destination,
            Destination::Tcp,
            Destination::Udp,
        ] {
            assert!(matches_attachment(
                &target(address),
                target,
                local,
                Some(private)
            ));
            assert!(!matches_attachment(
                &target(address),
                target,
                local,
                Some(another)
            ));
            assert!(!matches_attachment(
                &target(SocketAddr::from((private, 8081))),
                target,
                local,
                Some(private)
            ));
            assert!(!matches_attachment(&target(address), target, local, None));
            assert!(matches_attachment(&target(loopback), target, local, None));
        }
        assert!(!matches_attachment(
            &Destination::Http(address),
            Destination::Tcp,
            local,
            Some(private)
        ));
    }

    #[test]
    fn attachment_rejects_non_rfc1918_explicit_addresses_even_if_stored() {
        let local = NonZeroU16::new(8080).unwrap();
        for ip in [
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(127, 0, 0, 2),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::UNSPECIFIED,
        ] {
            let stored = Destination::Http(SocketAddr::from((ip, local.get())));
            assert!(!matches_attachment(
                &stored,
                Destination::Http,
                local,
                Some(ip)
            ));
        }
        let other_loopback = Destination::Http("127.0.0.2:8080".parse().unwrap());
        assert!(!matches_attachment(
            &other_loopback,
            Destination::Http,
            local,
            None
        ));
    }

    #[test]
    fn one_busy_policy_check_keeps_the_worker_and_a_fresh_check_resets_the_window() {
        let start = Instant::now();
        let mut policy = PolicyWatch::new(start);
        assert!(policy.keep(DispatchState::Busy, start + POLICY_CHECK_INTERVAL));
        assert!(policy.keep(DispatchState::Current, start + POLICY_FRESHNESS));
        assert!(policy.keep(
            DispatchState::Busy,
            start + POLICY_FRESHNESS + POLICY_CHECK_INTERVAL
        ));
    }

    #[test]
    fn sustained_contention_or_confirmed_denial_ends_the_route() {
        let start = Instant::now();
        let mut policy = PolicyWatch::new(start);
        assert!(!policy.keep(DispatchState::Busy, start + POLICY_FRESHNESS));
        assert!(!policy.keep(DispatchState::Denied, start));
    }
}
