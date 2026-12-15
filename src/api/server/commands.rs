//! Device decisions are serialized per admitted session and never take an identity from the wire.
use super::Management;
use crate::{
    client::commands::{self, Command, Decision, Reply},
    identity::OsEntropy,
    policy::{PublicBinding, RequestId},
    session::SessionHandle,
    stream::ReliableSession,
    transport::CloseReason,
};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::timeout;

pub(super) async fn serve<S: ReliableSession + 'static>(
    session: Arc<S>,
    site: Arc<Management>,
    handle: Arc<SessionHandle>,
    routes: &mut super::listener::Routes,
) -> CloseReason {
    let runtime = super::listener::Runtime {
        session: session.clone(),
        site: site.clone(),
        handle: handle.clone(),
    };
    loop {
        let Ok(mut stream) = session.accept().await else {
            return CloseReason::Unavailable;
        };
        let exchange = async {
            let command = commands::read::<_, Command>(&mut stream).await?;
            let reply = match command {
                Command::AttachHttpV1 {
                    request,
                    hostname,
                    local,
                } => {
                    if let Some(id) = RequestId::parse(&request)
                        && let Some(seconds) = runtime
                            .attach_http(id, hostname.clone(), local, routes)
                            .await
                    {
                        Reply::ServingV1 {
                            request,
                            hostname,
                            seconds,
                        }
                    } else {
                        Reply::RefusedV1
                    }
                }
                Command::AttachTcpV1 {
                    request,
                    public,
                    local,
                } => {
                    if let Some(id) = RequestId::parse(&request)
                        && let Some(seconds) = runtime.start(id, public, local, routes).await
                    {
                        Reply::ListeningV1 {
                            request,
                            public,
                            seconds,
                        }
                    } else {
                        Reply::RefusedV1
                    }
                }
                Command::AttachUdpV1 {
                    request,
                    public,
                    local,
                } => {
                    if session.datagrams().is_some()
                        && let Some(id) = RequestId::parse(&request)
                        && let Some(seconds) = runtime.start_udp(id, public, local, routes).await
                    {
                        Reply::DatagramV1 {
                            request,
                            public,
                            seconds,
                        }
                    } else {
                        Reply::RefusedV1
                    }
                }
                Command::UdpV1 { .. } if session.datagrams().is_none() => Reply::RefusedV1,
                Command::RenewV1 { request } => {
                    let renewed = match RequestId::parse(&request) {
                        Some(id) => routes.renew(&id, &runtime).await,
                        None => None,
                    };
                    match renewed {
                        Some(seconds) => Reply::RenewedV1 { request, seconds },
                        None => Reply::RefusedV1,
                    }
                }
                command => {
                    let query = matches!(command, Command::QueryV1 { .. });
                    let reply = execute(site.clone(), handle.clone(), command).await;
                    if let Reply::RequestV1 {
                        request, status, ..
                    } = &reply
                        && let Some(id) = RequestId::parse(request)
                    {
                        if *status == Decision::Released {
                            routes.stop(&id).await;
                        }
                        if query
                            && *status == Decision::Approved
                            && let Some((binding, seconds)) = routes.active(&id)
                        {
                            let request = request.clone();
                            match binding {
                                PublicBinding::Http(host) => {
                                    return commands::write(
                                        &mut stream,
                                        &Reply::ServingV1 {
                                            request,
                                            hostname: host.as_str().into(),
                                            seconds,
                                        },
                                    )
                                    .await;
                                }
                                PublicBinding::Tcp(public) => {
                                    return commands::write(
                                        &mut stream,
                                        &Reply::ListeningV1 {
                                            request,
                                            public: *public,
                                            seconds,
                                        },
                                    )
                                    .await;
                                }
                                PublicBinding::Udp(public) => {
                                    return commands::write(
                                        &mut stream,
                                        &Reply::DatagramV1 {
                                            request,
                                            public: *public,
                                            seconds,
                                        },
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                    reply
                }
            };
            commands::write(&mut stream, &reply).await
        };
        let _ = timeout(Duration::from_secs(3), exchange).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

// Only the single admitted blocking job may wait for a short policy read.
// Never retry a transaction or hold a lock across an async suspension.
fn acquire_store<T>(
    store: &std::sync::Mutex<T>,
    wait: Duration,
) -> Option<std::sync::MutexGuard<'_, T>> {
    let deadline = std::time::Instant::now() + wait;
    loop {
        match store.try_lock() {
            Ok(guard) => return Some(guard),
            Err(std::sync::TryLockError::Poisoned(_)) => return None,
            Err(std::sync::TryLockError::WouldBlock) => {
                let left = deadline.checked_duration_since(std::time::Instant::now())?;
                if left.is_zero() {
                    return None;
                }
                std::thread::sleep(left.min(Duration::from_millis(2)));
                if std::time::Instant::now() >= deadline {
                    return None;
                }
            }
        }
    }
}

async fn execute(site: Arc<Management>, handle: Arc<SessionHandle>, command: Command) -> Reply {
    let Ok(permit) = site.database.jobs.clone().try_acquire_owned() else {
        return Reply::BusyV1;
    };
    tokio::task::spawn_blocking(move || {
        let _job = permit;
        let Some(mut store) = acquire_store(&site.database.store, Duration::from_millis(100))
        else {
            return Reply::BusyV1;
        };
        let Ok(clock) = SystemTime::now().duration_since(UNIX_EPOCH) else {
            return Reply::BusyV1;
        };
        if !handle.is_current() {
            return Reply::RefusedV1;
        }
        let now = clock.as_secs();
        let device = handle.device();
        let enrollment = handle.enrollment();
        let result = match command {
            Command::QueryV1 { ref request } | Command::ReleaseV1 { ref request } => {
                let Some(id) = RequestId::parse(request) else {
                    return Reply::RefusedV1;
                };
                if matches!(command, Command::QueryV1 { .. }) {
                    store.device_route_request(device, enrollment, &id, now)
                } else {
                    store.release_route(device, enrollment, &id, now)
                }
            }
            other => {
                let Some((op, spec)) = other.spec(&site.zone) else {
                    return Reply::RefusedV1;
                };
                store.request_route(
                    device,
                    enrollment,
                    &op,
                    spec,
                    &site.reserved,
                    now,
                    &mut OsEntropy,
                )
            }
        };
        if !handle.is_current() {
            return Reply::RefusedV1;
        }
        result.map(Reply::from).unwrap_or(Reply::RefusedV1)
    })
    .await
    .unwrap_or(Reply::BusyV1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn short_read_contention_recovers_but_blocked_store_refuses_work() {
        let store = std::sync::Mutex::new(0);
        let held = store.lock().unwrap();
        assert!(acquire_store(&store, Duration::from_millis(5)).is_none());
        std::thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::channel();
            let shared = &store;
            let pending = scope.spawn(move || {
                tx.send(()).unwrap();
                *acquire_store(shared, Duration::from_secs(1)).unwrap() += 1;
            });
            rx.recv().unwrap();
            std::thread::sleep(Duration::from_millis(10));
            drop(held);
            pending.join().unwrap();
        });
        assert_eq!(*store.lock().unwrap(), 1);
    }
}
