//! Device decisions are serialized per admitted session and never take an identity from the wire.
use super::Management;
use crate::{
    client::commands::{self, Command, Reply},
    identity::OsEntropy,
    policy::RequestId,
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
) -> CloseReason {
    let runtime = super::listener::Runtime {
        session: session.clone(),
        site: site.clone(),
        handle: handle.clone(),
    };
    let mut routes = tokio::task::JoinSet::new();
    loop {
        while routes.try_join_next().is_some() {}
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
                        && runtime
                            .attach_http(id, hostname.clone(), local, &mut routes)
                            .await
                            .is_some()
                    {
                        Reply::ServingV1 { request, hostname }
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
                        && runtime
                            .start(id, public, local, &mut routes)
                            .await
                            .is_some()
                    {
                        Reply::ListeningV1 { request, public }
                    } else {
                        Reply::RefusedV1
                    }
                }
                other => execute(site.clone(), handle.clone(), other).await,
            };
            commands::write(&mut stream, &reply).await
        };
        let _ = timeout(Duration::from_secs(3), exchange).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn execute(site: Arc<Management>, handle: Arc<SessionHandle>, command: Command) -> Reply {
    let Ok(permit) = site.database.jobs.clone().try_acquire_owned() else {
        return Reply::BusyV1;
    };
    tokio::task::spawn_blocking(move || {
        let _job = permit;
        let Ok(mut store) = site.database.store.try_lock() else {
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
