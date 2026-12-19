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
                    private_ip,
                } => {
                    if let Some(id) = RequestId::parse(&request)
                        && let Some(seconds) = runtime
                            .attach_http(id, hostname.clone(), local, private_ip, routes)
                            .await
                    {
                        Reply::ServingV1 {
                            publication: site.application.publication(&hostname),
                            request,
                            hostname,
                            seconds,
                        }
                    } else {
                        Reply::RefusedV1
                    }
                }
                Command::StageReplaceHttpV1 {
                    predecessor,
                    operation,
                    local,
                    private_ip,
                    name,
                    expected_zone,
                } => {
                    if let Some(pred) = RequestId::parse(&predecessor)
                        && let Some(op) = crate::policy::OperationId::parse(&operation)
                        && let Some((new_id, hostname)) = runtime
                            .stage_replace_http(
                                pred,
                                op,
                                name,
                                expected_zone,
                                local,
                                private_ip,
                                routes,
                            )
                            .await
                    {
                        Reply::RequestV1 {
                            request: new_id.to_string(),
                            binding: format!("https://{hostname}"),
                            status: Decision::Approved,
                        }
                    } else {
                        Reply::RefusedV1
                    }
                }
                Command::CommitReplaceHttpV1 {
                    predecessor,
                    request,
                    operation,
                    hostname,
                    local,
                    private_ip,
                } => {
                    if let Some(pred) = RequestId::parse(&predecessor)
                        && let Some(new_id) = RequestId::parse(&request)
                        && let Some(op) = crate::policy::OperationId::parse(&operation)
                        && let Some(seconds) = runtime
                            .replace_http(
                                pred,
                                new_id,
                                op,
                                hostname.clone(),
                                local,
                                private_ip,
                                routes,
                            )
                            .await
                    {
                        Reply::ServingV1 {
                            publication: site.application.publication(&hostname),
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
                    private_ip,
                } => {
                    if let Some(id) = RequestId::parse(&request)
                        && let Some(seconds) =
                            runtime.start(id, public, local, private_ip, routes).await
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
                    private_ip,
                } => {
                    if session.datagrams().is_some()
                        && let Some(id) = RequestId::parse(&request)
                        && let Some(seconds) = runtime
                            .start_udp(id, public, local, private_ip, routes)
                            .await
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
                    match (
                        RequestId::parse(&request),
                        site.route_jobs.clone().try_acquire_owned(),
                    ) {
                        (Some(id), Ok(permit)) => match routes.renew(&id, &runtime, permit).await {
                            Some(seconds) => Reply::RenewedV1 { request, seconds },
                            None => Reply::RefusedV1,
                        },
                        (Some(_), Err(tokio::sync::TryAcquireError::NoPermits))
                            if handle.is_current() =>
                        {
                            Reply::BusyV1
                        }
                        _ => Reply::RefusedV1,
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
                                            publication: site
                                                .application
                                                .publication(host.as_str()),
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

// Give stop commands a short opportunity to drain an in-flight database job.
// No write has started while queued. Never replay a command after admission.
async fn command_permit(
    jobs: Arc<tokio::sync::Semaphore>,
    stopping: bool,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    if stopping {
        timeout(Duration::from_millis(250), jobs.acquire_owned())
            .await
            .ok()?
            .ok()
    } else {
        jobs.try_acquire_owned().ok()
    }
}

async fn execute(site: Arc<Management>, handle: Arc<SessionHandle>, command: Command) -> Reply {
    let stopping = matches!(&command, Command::ReleaseV1 { .. });
    let Some(permit) = command_permit(site.database.jobs.clone(), stopping).await else {
        return Reply::BusyV1;
    };
    tokio::task::spawn_blocking(move || {
        let _job = permit;
        let budget = Duration::from_millis(if stopping { 500 } else { 100 });
        let Some(mut store) = acquire_store(&site.database.store, budget) else {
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
                // Preserve exact names on the management domain. Only an interactive
                // temporary request may fall back to the operator's delegated child.
                let mut zone = site.zone.as_str();
                if let Command::HttpV1 {
                    name: Some(label),
                    persistent: false,
                    expected_zone: None,
                    ..
                } = &other
                    && let Some(child) = site.reserved.trusted_http_zone()
                    && child.as_str() != zone
                {
                    let allowed = store.reader().query_row(
                        "SELECT EXISTS(SELECT 1 FROM grants WHERE enrollment=?1 AND status='active'
                            AND expires_at>?2 AND dynamic_http=1 AND hostname=?3)
                        AND NOT EXISTS(SELECT 1 FROM grants WHERE enrollment=?1 AND status='active'
                            AND expires_at>?2 AND dynamic_http=0 AND hostname=?4)",
                        rusqlite::params![
                            enrollment.as_bytes().as_slice(),
                            now as i64,
                            child.as_str(),
                            format!("{label}.{zone}")
                        ],
                        |row| row.get::<_, bool>(0),
                    );
                    match allowed {
                        Ok(true) => zone = child.as_str(),
                        Ok(false) => {}
                        Err(_) => return Reply::BusyV1,
                    }
                }
                let Some((op, spec)) = other.spec(zone) else {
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

    #[tokio::test]
    async fn only_stop_waits_for_a_busy_database_and_the_wait_is_bounded() {
        let jobs = Arc::new(tokio::sync::Semaphore::new(1));
        let held = jobs.clone().try_acquire_owned().unwrap();
        assert!(command_permit(jobs.clone(), false).await.is_none());
        let release = async {
            tokio::task::yield_now().await;
            drop(held);
        };
        let (permit, ()) = tokio::join!(command_permit(jobs.clone(), true), release);
        let permit = permit.unwrap();
        assert!(
            timeout(Duration::from_secs(2), command_permit(jobs.clone(), true))
                .await
                .unwrap()
                .is_none()
        );
        drop(permit);
        assert_eq!(jobs.available_permits(), 1);
    }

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
