//! Loopback application routing. The session task owns each lease.
use super::listener::Runtime;
use crate::{
    http_bridge::{self, HttpLimits, HttpRoute, OriginScheme},
    policy::{Authorization, Destination, PublicBinding, RequestId},
    quic::{CancelToken, cancel_pair},
    stream::ReliableSession,
};
use std::{
    collections::HashMap,
    io,
    num::NonZeroU16,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, task::JoinSet};

#[derive(Default)]
pub(super) struct Registry(Mutex<HashMap<String, Weak<Lease>>>);
struct Lease {
    runtime: Runtime,
    auth: Authorization,
    cancel: CancelToken,
}
struct Registration(Arc<Lease>, String);
impl Drop for Registration {
    fn drop(&mut self) {
        if let Ok(mut map) = self.0.runtime.site.application.0.lock() {
            map.remove(&self.1);
        }
    }
}
impl Runtime {
    pub(super) async fn attach_http(
        &self,
        id: RequestId,
        hostname: String,
        local: NonZeroU16,
        routes: &mut JoinSet<()>,
    ) -> Option<()> {
        if !self.site.loopback_application || routes.len() >= 16 {
            return None;
        }
        let name = hostname.clone();
        let auth = self
            .check(move |store, h, now| {
                let a = store.authorization(&id, now).ok()?;
                if a.enrollment() != h.enrollment()
                    || a.persistent()
                    || !matches!(a.public(),PublicBinding::Http(host) if host.as_str()==name)
                    || a.destination() != &Destination::local_http(local)
                {
                    return None;
                }
                store.reserve_route(&a, h, now).ok()?;
                store.activate_route(&a, h, true, true, now).ok()?;
                Some(a)
            })
            .await?;
        let (trigger, cancel) = cancel_pair();
        let lease = Arc::new(Lease {
            runtime: self.clone(),
            auth,
            cancel,
        });
        let mut map = self.site.application.0.lock().ok()?;
        if map.contains_key(&hostname) || !self.handle.is_current() {
            return None;
        }
        map.insert(hostname.clone(), Arc::downgrade(&lease));
        let registration = Registration(lease, hostname);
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
        http_bridge::forward_request(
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
                        .session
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
        .await
    }
}
