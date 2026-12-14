//! Exact-host application routing. The session task owns each lease.
use super::listener::Runtime;
use crate::{
    http_bridge::{self, HttpLimits, HttpRoute, OriginScheme},
    policy::{Authorization, Destination, PublicBinding, RequestId},
    quic::{CancelToken, cancel_pair},
    stream::{ReliableSession, ReliableStream, StreamError},
};
use std::{
    collections::HashMap,
    future::Future,
    io,
    num::NonZeroU16,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, task::JoinSet};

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

struct Lease {
    runtime: Arc<dyn HttpSessionRuntime>,
    auth: Authorization,
    cancel: CancelToken,
}
struct Registration(Arc<Lease>, Arc<super::Management>, String);
impl Drop for Registration {
    fn drop(&mut self) {
        if let Ok(mut map) = self.1.application.0.lock() {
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
        routes: &mut JoinSet<()>,
    ) -> Option<()> {
        if !self.site.application_enabled || routes.len() >= 16 {
            return None;
        }
        let runtime = Arc::new(self.clone());
        let (trigger, cancel) = cancel_pair();
        let registration = self
            .check(move |store, h, now| {
                let auth = store.authorization(&id, now).ok()?;
                let PublicBinding::Http(host) = auth.public() else {
                    return None;
                };
                if auth.enrollment() != h.enrollment()
                    || auth.persistent()
                    || host.as_str() != hostname
                    || auth.destination() != &Destination::local_http(local)
                {
                    return None;
                }
                // The store lock serializes all publishers. Readers recheck durable
                // readiness under that same lock before opening a stream. Never
                // hold the application registry lock during a SQLite operation.
                let site = runtime.site.clone();
                let lease = Arc::new(Lease {
                    runtime: runtime.clone(),
                    auth,
                    cancel,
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
                store.reserve_route(auth, h, now).ok()?;
                store.activate_route(auth, h, true, true, now).ok()?;
                Some(registration)
            })
            .await?;
        routes.spawn(async move {
            while registration.0.runtime.current(&registration.0.auth).await {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            drop(trigger);
            drop(registration);
        });
        Some(())
    }
}
impl Registry {
    pub(super) async fn serve(
        &self,
        req: http::Request<hyper::body::Incoming>,
    ) -> http::Response<http_bridge::ProxyBody> {
        let lookup = || {
            let raw = req.headers().get(http::header::HOST)?.to_str().ok()?;
            let name = http_bridge::exact_public_host(raw)
                .ok()?
                .to_ascii_lowercase();
            let lease = self.0.lock().ok()?.get(&name)?.upgrade()?;
            let route = HttpRoute::new(&name, OriginScheme::Http, &name, 80).ok()?;
            Some((lease, route))
        };
        let Some((lease, route)) = lookup() else {
            return http_bridge::empty_response(http::StatusCode::NOT_FOUND);
        };
        let mut cancel = lease.cancel.clone();
        let mut response = http_bridge::forward_request(
            req,
            route,
            move |_| {
                let lease = lease.clone();
                async move {
                    let runtime = &lease.runtime;
                    if !runtime.current(&lease.auth).await {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    let mut stream = runtime
                        .open()
                        .await
                        .map_err(|_| io::ErrorKind::ConnectionAborted)?;
                    if !runtime.current(&lease.auth).await {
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
        response.headers_mut().insert(
            http::header::CACHE_CONTROL,
            http::HeaderValue::from_static("no-store"),
        );
        response
    }
}
