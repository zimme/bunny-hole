//! Exact-host application routing. The session task owns each lease.
use super::listener::{
    POLICY_CHECK_INTERVAL, PolicyWatch, Routes, Runtime, lease_seconds, matches_attachment,
};
use crate::client::commands::Publication;
use crate::{
    http_bridge::{self, HttpLimits, HttpRoute, OriginScheme},
    policy::{Authorization, Destination, PublicBinding, RequestId},
    quic::{CancelToken, cancel_pair},
    routes::lease_ended,
    stream::{ReliableSession, ReliableStream, StreamError},
};
use std::{
    collections::{BTreeSet, HashMap},
    future::Future,
    io,
    net::Ipv4Addr,
    num::NonZeroU16,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, sync::watch, time::Instant};

#[derive(Default)]
pub(super) struct Registry(Mutex<HashMap<String, Weak<Lease>>>);
type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

trait HttpSessionRuntime: Send + Sync {
    fn current<'a>(&'a self, auth: &'a Authorization) -> BoxFuture<'a, bool>;
    fn open<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn ReliableStream>, StreamError>>;
}

impl<S: ReliableSession + 'static> HttpSessionRuntime for Runtime<S> {
    fn current<'a>(&'a self, auth: &'a Authorization) -> BoxFuture<'a, bool> {
        Box::pin(Runtime::current(self, auth))
    }

    fn open<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn ReliableStream>, StreamError>> {
        Box::pin(async move {
            self.session
                .open()
                .await
                .map(|stream| Box::new(stream) as Box<dyn ReliableStream>)
        })
    }
}

struct Gate {
    id: [u8; 32],
    state: Mutex<Option<Publication>>,
}
impl Gate {
    fn update(&self, id: &[u8; 32], next: Option<Publication>) {
        if self.id == *id
            && let Ok(mut state) = self.state.lock()
        {
            *state = next;
        }
    }
    fn status(&self) -> Option<Publication> {
        self.state
            .lock()
            .map(|state| *state)
            .unwrap_or(Some(Publication::Blocked))
    }
}
struct Lease {
    gate: Gate,
    runtime: Arc<dyn HttpSessionRuntime>,
    auth: Authorization,
    cancel: CancelToken,
    dynamic_http: bool,
}
struct Registration(Arc<Lease>, Arc<super::Management>, String);
impl Drop for Registration {
    fn drop(&mut self) {
        if let Ok(mut map) = self.1.application.0.lock()
            && map
                .get(&self.2)
                .is_some_and(|entry| entry.ptr_eq(&Arc::downgrade(&self.0)))
        {
            map.remove(&self.2);
        }
    }
}
impl<S: ReliableSession + 'static> Runtime<S> {
    pub(super) async fn attach_http(
        &self,
        id: RequestId,
        hostname: String,
        local: NonZeroU16,
        private_ip: Option<Ipv4Addr>,
        routes: &mut Routes,
    ) -> Option<u64> {
        if !self.site.application_enabled || !routes.can_attach(&id) {
            return None;
        }
        let runtime = Arc::new(self.clone());
        let started = Instant::now();
        let (trigger, cancel) = cancel_pair();
        let (registration, seconds) = self
            .check(move |store, h, now| {
                let auth = store.authorization(&id, now).ok()?;
                let PublicBinding::Http(host) = auth.public() else {
                    return None;
                };
                if auth.enrollment() != h.enrollment()
                    || host.as_str() != hostname
                    || !matches_attachment(auth.destination(), Destination::Http, local, private_ip)
                {
                    return None;
                }
                // The store lock serializes all publishers. Readers recheck durable
                // readiness under that same lock before opening a stream. Never
                // hold the application registry lock during a SQLite operation.
                let dynamic_http = store
                    .reader()
                    .query_row(
                        "SELECT dynamic_http FROM grants WHERE id = ?1",
                        [auth.grant().as_bytes().as_slice()],
                        |row| row.get::<_, bool>(0),
                    )
                    .ok()?;
                let site = runtime.site.clone();
                let lease = Arc::new(Lease {
                    gate: Gate {
                        id: super::provision::publication_id(id.as_bytes(), h.generation().get()),
                        state: Mutex::new(
                            (dynamic_http && site.integrated).then_some(Publication::Pending),
                        ),
                    },
                    runtime: runtime.clone(),
                    auth,
                    cancel,
                    dynamic_http,
                });
                {
                    let mut map = site.application.0.lock().ok()?;
                    if map.contains_key(&hostname) || !h.is_current() {
                        return None;
                    }
                    map.insert(hostname.clone(), Arc::downgrade(&lease));
                }
                let registration = Registration(lease, site, hostname);
                let auth = &registration.0.auth;
                store.reserve_runtime_route(auth, h, now).ok()?;
                let reservation = store.activate_route(auth, h, true, true, now).ok()?;
                let seconds = lease_seconds(auth, &reservation, now);
                (seconds > 0).then_some((registration, seconds))
            })
            .await?;
        let auth = registration.0.auth.clone();
        self.install_http_worker(registration, trigger, auth, started, seconds, routes);
        Some(seconds)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn stage_replace_http(
        &self,
        predecessor: RequestId,
        operation: crate::policy::OperationId,
        name: String,
        expected_zone: String,
        local: NonZeroU16,
        private_ip: Option<Ipv4Addr>,
        routes: &mut Routes,
    ) -> Option<(RequestId, String)> {
        if !self.site.application_enabled
            || !routes.is_active_route(&predecessor)
            || expected_zone != self.site.zone
            || name.contains('.')
            || private_ip.is_some_and(|ip| !ip.is_private())
        {
            return None;
        }
        let host = crate::policy::Hostname::parse(&format!("{name}.{expected_zone}")).ok()?;
        let hostname = host.as_str().to_owned();
        let ip = private_ip.unwrap_or(Ipv4Addr::LOCALHOST);
        let spec = crate::policy::RouteSpec {
            public: crate::policy::PublicRequest::Http(Some(host)),
            destination: Destination::Http((ip, local.get()).into()),
            persistent: true,
            private_network: private_ip.is_some(),
            lifetime: 3600,
        };
        let reserved = self.site.reserved.clone();
        let verified = self
            .check(move |store, h, now| {
                store
                    .validate_http_replacement(
                        h.device(),
                        h,
                        &predecessor,
                        &operation,
                        spec,
                        &reserved,
                        now,
                    )
                    .ok()
            })
            .await?;
        if verified.as_str() != hostname {
            return None;
        }
        let new_id = RequestId::random(&mut crate::identity::OsEntropy).ok()?;
        if new_id == predecessor
            || !routes.stage_replacement(
                new_id,
                predecessor,
                operation,
                hostname.clone(),
                local,
                private_ip,
            )
        {
            return None;
        }
        Some((new_id, hostname))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn replace_http(
        &self,
        predecessor: RequestId,
        new_id: RequestId,
        operation: crate::policy::OperationId,
        hostname: String,
        local: NonZeroU16,
        private_ip: Option<Ipv4Addr>,
        routes: &mut Routes,
    ) -> Option<u64> {
        if !self.site.application_enabled
            || !routes.is_active_route(&predecessor)
            || private_ip.is_some_and(|ip| !ip.is_private())
            || !routes.take_replacement(
                &new_id,
                &predecessor,
                &operation,
                &hostname,
                local,
                private_ip,
            )
        {
            return None;
        }
        let host = crate::policy::Hostname::parse(&hostname).ok()?;
        let ip = private_ip.unwrap_or(Ipv4Addr::LOCALHOST);
        let spec = crate::policy::RouteSpec {
            public: crate::policy::PublicRequest::Http(Some(host)),
            destination: Destination::Http((ip, local.get()).into()),
            persistent: true,
            private_network: private_ip.is_some(),
            lifetime: 3600,
        };
        let runtime = Arc::new(self.clone());
        let started = Instant::now();
        let (trigger, cancel) = cancel_pair();
        let (registration, seconds) = self
            .check(move |store, h, now| {
                let site = runtime.site.clone();
                {
                    let map = site.application.0.lock().ok()?;
                    let current_owner = map
                        .get(&hostname)
                        .and_then(Weak::upgrade)
                        .is_some_and(|entry| entry.auth.request() == &predecessor);
                    if !current_owner || !h.is_current() {
                        return None;
                    }
                }
                let (auth, reservation) = store
                    .replace_http_route_with_id(
                        h.device(),
                        h,
                        &predecessor,
                        &operation,
                        spec,
                        &site.reserved,
                        now,
                        &mut crate::identity::OsEntropy,
                        Some(new_id),
                    )
                    .ok()?;
                let seconds = lease_seconds(&auth, &reservation, now);
                if seconds == 0 || !h.is_current() {
                    return None;
                }
                let lease = Arc::new(Lease {
                    gate: Gate {
                        id: super::provision::publication_id(
                            new_id.as_bytes(),
                            h.generation().get(),
                        ),
                        state: Mutex::new(None),
                    },
                    runtime: runtime.clone(),
                    auth,
                    cancel,
                    dynamic_http: false,
                });
                {
                    let mut map = site.application.0.lock().ok()?;
                    map.insert(hostname.clone(), Arc::downgrade(&lease));
                }
                Some((Registration(lease, site, hostname), seconds))
            })
            .await?;
        let auth = registration.0.auth.clone();
        self.install_http_worker(registration, trigger, auth, started, seconds, routes);
        routes.stop(&predecessor).await;
        Some(seconds)
    }

    fn install_http_worker(
        &self,
        registration: Registration,
        trigger: crate::quic::CancelTrigger,
        auth: Authorization,
        started: Instant,
        seconds: u64,
        routes: &mut Routes,
    ) {
        let mut cancel = registration.0.cancel.clone();
        let (deadline, expires) = watch::channel(started + Duration::from_secs(seconds));
        let trigger = Arc::new(trigger);
        let task_trigger = trigger.clone();
        let activity = self
            .site
            .activity
            .track(&auth, &self.handle, &cancel, expires.clone());
        let runtime = self.clone();
        let task = tokio::spawn(async move {
            let _activity = activity;
            let check_policy = async {
                let mut policy = PolicyWatch::new(Instant::now());
                let mut checks = tokio::time::interval(POLICY_CHECK_INTERVAL);
                checks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    checks.tick().await;
                    let state = runtime.dispatch_state(&registration.0.auth).await;
                    if !policy.keep(state, Instant::now()) {
                        break;
                    }
                }
            };
            tokio::select! {
                _ = cancel.cancelled() => {},
                _ = lease_ended(expires) => {},
                _ = check_policy => {},
            }
            task_trigger.cancel(crate::transport::CloseReason::RouteGone);
            drop(registration);
        });
        routes.install(auth, trigger, deadline, task);
    }
}
fn viewer_route(
    name: &str,
    dynamic_http: bool,
    websocket_hosts: &BTreeSet<String>,
) -> Option<HttpRoute> {
    let route = HttpRoute::new(name, OriginScheme::Http, name, 80).ok()?;
    Some(route.with_websocket(!dynamic_http && websocket_hosts.contains(name)))
}

impl Registry {
    pub(super) fn publication(&self, name: &str) -> Option<Publication> {
        let lease = self.0.lock().ok().and_then(|map| map.get(name)?.upgrade());
        match lease {
            Some(lease) => lease.gate.status(),
            None => Some(Publication::Blocked),
        }
    }
    pub(super) fn publish(&self, intent: &crate::provision::Intent, result: Option<Publication>) {
        if let Some(lease) = self
            .0
            .lock()
            .ok()
            .and_then(|map| map.get(&intent.hostname)?.upgrade())
        {
            lease.gate.update(&intent.id, result);
        }
    }

    pub(super) async fn serve(
        &self,
        req: http::Request<hyper::body::Incoming>,
        websocket_hosts: &BTreeSet<String>,
    ) -> http::Response<http_bridge::ProxyBody> {
        let lookup = || {
            let raw = req.headers().get(http::header::HOST)?.to_str().ok()?;
            let name = http_bridge::exact_public_host(raw)
                .ok()?
                .to_ascii_lowercase();
            let lease = self.0.lock().ok()?.get(&name)?.upgrade()?;
            lease.gate.status().is_none().then_some(())?;
            let route = viewer_route(&name, lease.dynamic_http, websocket_hosts)?;
            Some((lease, route))
        };
        let Some((lease, route)) = lookup() else {
            return http_bridge::empty_response(http::StatusCode::NOT_FOUND);
        };
        if lease.cancel.is_cancelled() || !lease.runtime.current(&lease.auth).await {
            return http_bridge::empty_response(http::StatusCode::NOT_FOUND);
        }
        let mut cancel = lease.cancel.clone();
        let for_stream = lease.clone();
        let mut response = http_bridge::forward_request(
            req,
            route,
            move |_| {
                let lease = for_stream.clone();
                async move {
                    let runtime = &lease.runtime;
                    if lease.cancel.is_cancelled() || !runtime.current(&lease.auth).await {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    let mut stream = runtime
                        .open()
                        .await
                        .map_err(|_| io::ErrorKind::ConnectionAborted)?;
                    if lease.cancel.is_cancelled() || !runtime.current(&lease.auth).await {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    let mut bytes = [0; 22];
                    bytes[..4].copy_from_slice(b"BHH1");
                    bytes[4..20].copy_from_slice(lease.auth.request().as_bytes());
                    bytes[20..].copy_from_slice(&80u16.to_be_bytes());
                    stream.write_all(&bytes).await?;
                    Ok(stream)
                }
            },
            HttpLimits::default(),
            &mut cancel,
        )
        .await;
        // An authorization loss during stream open is a retired route. Preserve
        // genuine upstream failures while the exact route remains authorized.
        if response.status() == http::StatusCode::BAD_GATEWAY
            && (lease.cancel.is_cancelled() || !lease.runtime.current(&lease.auth).await)
        {
            return http_bridge::empty_response(http::StatusCode::NOT_FOUND);
        }
        response.headers_mut().insert(
            http::header::CACHE_CONTROL,
            http::HeaderValue::from_static("no-store"),
        );
        response
    }
}

// These runtime bindings own an exact-host registration or an opt-in loopback
// listener. Provider-owned resources need an independent cleanup proof.
pub(super) async fn retire_disconnected(site: &Arc<super::Management>) -> io::Result<()> {
    let site = site.clone();
    tokio::task::spawn_blocking(move || {
        let mut store = site
            .database
            .store
            .lock()
            .map_err(|_| io::Error::other("store unavailable"))?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| io::Error::other("clock unavailable"))?
            .as_secs();
        retire(&mut store, now, |binding| match binding {
            PublicBinding::Http(host) => site
                .application
                .0
                .lock()
                .is_ok_and(|map| !map.contains_key(host.as_str())),
            PublicBinding::Udp(port) => site
                .udp_exposure
                .address(port.get())
                .is_some_and(|ip| std::net::UdpSocket::bind((ip, port.get())).is_ok()),
            PublicBinding::Tcp(port) => site
                .tcp_exposure
                .address(port.get())
                .is_some_and(|ip| std::net::TcpListener::bind((ip, port.get())).is_ok()),
        })
        .map_err(|_| io::Error::other("route reservation cleanup failed"))
    })
    .await
    .map_err(|_| io::Error::other("route cleanup worker failed"))?
}

fn retire(
    store: &mut crate::store::Store,
    now: u64,
    removed: impl Fn(&PublicBinding) -> bool,
) -> Result<(), crate::policy::PolicyError> {
    use crate::policy::WorkKind;
    // Leave the owner recovery path available if the clock needs confirmation.
    match store.sweep_policy(now) {
        Err(crate::policy::PolicyError::ClockJump) => return Ok(()),
        result => result?,
    }
    let pending = store.policy_work()?;
    if !pending.iter().any(|item| item.kind == WorkKind::Cleanup) {
        return Ok(());
    }
    let reservations: HashMap<_, _> = store
        .route_reservations()?
        .into_iter()
        .map(|r| (r.request, r))
        .collect();
    for item in pending
        .into_iter()
        .filter(|item| item.kind == WorkKind::Cleanup)
    {
        let Some(id) = item.request else { continue };
        let Some(reservation) = reservations.get(&id) else {
            store.complete_policy_work(item.seq)?;
            continue;
        };
        if removed(&reservation.public) {
            store.complete_route_cleanup(item.seq, now, true)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_http_cannot_inherit_a_viewer_websocket_allowlist() {
        let name = "api.dev.example.com";
        let allowlist = BTreeSet::from([name.to_owned()]);
        let plain_route = HttpRoute::new(name, OriginScheme::Http, name, 80).unwrap();

        assert_eq!(
            viewer_route(name, true, &allowlist),
            Some(plain_route.clone())
        );
        assert_eq!(
            viewer_route(name, false, &allowlist),
            Some(plain_route.clone().with_websocket(true)),
        );
        assert_eq!(
            viewer_route(name, false, &BTreeSet::new()),
            Some(plain_route)
        );
    }
}

#[test]
fn publication_is_bound_to_the_attached_request_and_generation() {
    let gate = Gate {
        id: [1; 32],
        state: Mutex::new(Some(Publication::Pending)),
    };
    gate.update(&[2; 32], None);
    assert_eq!(gate.status(), Some(Publication::Pending));
    gate.update(&[1; 32], Some(Publication::Blocked));
    assert_eq!(gate.status(), Some(Publication::Blocked));
    gate.update(&[1; 32], None);
    assert!(gate.status().is_none());
}
