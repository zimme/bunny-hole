//! Separate HTTP origins. Only the management socket can serve discovery.
//! The edge terminates HTTPS. Never infer the public authority from proxy headers.
use crate::{
    config::HostConfig,
    identity::{
        OsEntropy,
        descriptor::{CONTENT_TYPE, ConnectorEndpoint, Descriptor, Transport},
    },
    store::open_host_state,
};
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use std::{convert::Infallible, io, sync::Arc, time::Duration};
use tokio::{net::TcpListener, task::JoinSet, time::timeout};

mod devices;
mod enrollment;
mod owner;
struct Management {
    owner: Arc<crate::owner::OwnerAuthority>,
    readers: tokio::sync::Semaphore,
    pages: Arc<std::sync::Mutex<devices::Pages>>,
    identity: Arc<crate::identity::HostIdentity>,
    database: Database<crate::store::Store>,
    sessions: Arc<crate::session::SessionOwner>,
    limiter: std::sync::Mutex<super::PreAuthLimiter>,
    started: std::time::Instant,
    host: String,
    descriptor: Bytes,
    reserved: crate::policy::Reserved,
}

struct Database<T> {
    store: Arc<std::sync::Mutex<T>>,
    jobs: Arc<tokio::sync::Semaphore>,
}

impl<T: Send + 'static> Database<T> {
    fn new(store: T) -> Self {
        Self {
            store: Arc::new(std::sync::Mutex::new(store)),
            jobs: Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }

    // At most one management job can be queued or executing, even if its
    // request times out while the blocking worker is still running.
    async fn run(
        &self,
        operation: impl FnOnce(&mut T) -> Response<Full<Bytes>> + Send + 'static,
    ) -> Response<Full<Bytes>> {
        let Ok(permit) = self.jobs.clone().try_acquire_owned() else {
            return enrollment::error(503, "busy");
        };
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            match store.try_lock() {
                Ok(mut store) => operation(&mut store),
                Err(std::sync::TryLockError::WouldBlock) => enrollment::error(503, "busy"),
                Err(std::sync::TryLockError::Poisoned(_)) => enrollment::error(500, "internal"),
            }
        })
        .await
        .unwrap_or_else(|_| enrollment::error(500, "internal"))
    }
}

async fn handle(
    peer: std::net::IpAddr,
    req: Request<Incoming>,
    management: Option<&Management>,
) -> Response<Full<Bytes>> {
    let reply = |status, mime, body| {
        Response::builder()
            .status(status)
            .header(header::CACHE_CONTROL, "no-store")
            .header(header::CONTENT_TYPE, mime)
            .header("x-content-type-options", "nosniff")
            .header("referrer-policy","no-referrer")
            .header("x-frame-options","DENY")
            .header("content-security-policy","default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            .body(Full::new(body))
            .unwrap()
    };
    let missing = || reply(StatusCode::NOT_FOUND, "text/plain", Bytes::new());
    let Some(site) = management else {
        return missing();
    };
    let mut hosts = req.headers().get_all(header::HOST).iter();
    if hosts.next().map(|h| h.as_bytes()) != Some(site.host.as_bytes())
        || hosts.next().is_some()
        || req.uri().authority().is_some()
    {
        return missing();
    }
    let _permit = if req.method() == Method::POST {
        let Ok(permit) = site.readers.try_acquire() else {
            return enrollment::error(503, "busy");
        };
        Some(permit)
    } else {
        None
    };
    let path = req.uri().path();
    if path == "/api/v1/owner/overview"
        || path == "/api/v1/owner/enrollments"
        || path.starts_with("/api/v1/owner/enrollments/")
        || path.starts_with("/api/v1/owner/grants/")
        || path == "/api/v1/owner/commands/challenges"
    {
        let revoking = req.method() == Method::POST
            && path.starts_with("/api/v1/owner/enrollments/")
            && path.ends_with("/revoke");
        let response = devices::handle(site, req).await;
        if revoking
            && response.status().is_success()
            && site.sessions.process_disconnects().await.is_err()
        {
            return enrollment::error(503, "busy");
        }
        return response;
    }
    if req.uri().query().is_some() {
        return missing();
    }
    if path.starts_with("/api/v1/owner/") {
        return owner::handle(site, peer, req).await;
    }
    if req.method() == Method::POST {
        let path = req.uri().path();
        if path == "/api/v1/enrollments" {
            return enrollment::handle(site, peer, req, None).await;
        }
        if let Some(id) = path
            .strip_prefix("/api/v1/enrollments/")
            .and_then(|s| s.strip_suffix("/status"))
            .and_then(crate::identity::EnrollmentId::parse)
        {
            return enrollment::handle(site, peer, req, Some(id)).await;
        }
    }
    if req.method() != Method::GET
        || req.headers().contains_key(header::TRANSFER_ENCODING)
        || req.headers().contains_key(header::CONTENT_LENGTH)
    {
        return missing();
    }
    match req.uri().path() {
        "/" => reply(
            StatusCode::OK,
            "text/html; charset=utf-8",
            Bytes::from_static(include_bytes!("../../dashboard/index.html")),
        ),
        "/dashboard/style.css" => reply(
            StatusCode::OK,
            "text/css",
            Bytes::from_static(include_bytes!("../../dashboard/style.css")),
        ),
        "/dashboard/app.js" => reply(
            StatusCode::OK,
            "text/javascript",
            Bytes::from_static(include_bytes!("../../dashboard/app.js")),
        ),
        "/dashboard/grants.js" => reply(
            StatusCode::OK,
            "text/javascript",
            Bytes::from_static(include_bytes!("../../dashboard/grants.js")),
        ),
        "/dashboard/digest.js" => reply(
            StatusCode::OK,
            "text/javascript",
            Bytes::from_static(include_bytes!("../../dashboard/digest.js")),
        ),
        "/.well-known/bunny-hole" => reply(StatusCode::OK, CONTENT_TYPE, site.descriptor.clone()),
        "/healthz" => reply(StatusCode::OK, "text/plain", Bytes::from_static(b"ok\n")),
        _ => missing(),
    }
}

async fn serve(listener: TcpListener, management: Option<Arc<Management>>) -> io::Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        while tasks.try_join_next().is_some() {}
        if tasks.len() >= 128 {
            tasks.join_next().await;
            continue;
        }
        let (socket, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        };
        let site = management.clone();
        tasks.spawn(async move {
            let service = service_fn(move |request| {
                let site = site.clone();
                async move { Ok::<_, Infallible>(handle(peer.ip(), request, site.as_deref()).await) }
            });
            let mut http = http1::Builder::new();
            http.keep_alive(false).max_headers(64).max_buf_size(16384);
            let _ = timeout(
                Duration::from_secs(5),
                http.serve_connection(TokioIo::new(socket), service),
            )
            .await;
        });
    }
}

/// Bootstrap both sockets before accepting any requests. Keep the identity and
/// SQLite connection alive for the lifetime of the host.
pub async fn run(config: HostConfig) -> io::Result<()> {
    let host = config.management_host();
    let domain = config.domain.clone();
    let management = TcpListener::bind(config.management_listen).await?;
    let application = TcpListener::bind(config.application_listen).await?;
    let rp = crate::owner::RelyingParty::new(&host, &format!("https://{host}"))
        .map_err(|_| io::Error::other("invalid management origin"))?;
    let (state, owner) = tokio::task::spawn_blocking(move || {
        let mut state = open_host_state(&config.state_dir, &mut OsEntropy, Duration::from_secs(2))
            .map_err(|_| io::Error::other("state initialization failed"))?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| io::Error::other("clock unavailable"))?
            .as_secs();
        let (owner, _) = crate::owner::OwnerAuthority::bootstrap(
            &mut state.store,
            config.owner_public_key,
            rp,
            now,
        )
        .map_err(|_| io::Error::other("owner initialization failed"))?;
        Ok::<_, io::Error>((state, owner))
    })
    .await??;
    eprintln!(
        "Bunny Hole host fingerprint {}",
        crate::identity::host_fingerprint(&state.identity.public_key())
    );
    let descriptor = Descriptor::new(
        &format!("https://{host}"),
        state.identity.public_key(),
        vec![ConnectorEndpoint {
            transport: Transport::Wss,
            authority: host.clone(),
        }],
    )
    .and_then(|d| d.sign(&state.identity))
    .map_err(|_| io::Error::other("invalid descriptor"))?;
    // Reserve the web and transport listener ports from explicit owner grants.
    let reserved = crate::policy::Reserved::new(
        crate::policy::Hostname::parse(&domain)
            .map_err(|_| io::Error::other("invalid domain policy"))?,
        crate::policy::Hostname::parse(&host)
            .map_err(|_| io::Error::other("invalid management policy"))?,
        [
            80,
            443,
            management.local_addr()?.port(),
            application.local_addr()?.port(),
        ]
        .into_iter()
        .filter_map(std::num::NonZeroU16::new)
        .collect(),
        [443]
            .into_iter()
            .filter_map(std::num::NonZeroU16::new)
            .collect(),
    );
    let database = Database::new(state.store);
    let sessions = Arc::new(crate::session::SessionOwner::new(
        database.store.clone(),
        Duration::from_secs(2),
        Box::new(crate::identity::SystemClock),
    ));
    sessions
        .process_disconnects()
        .await
        .map_err(|_| io::Error::other("disconnect recovery failed"))?;
    let site = Management {
        owner: Arc::new(owner),
        readers: tokio::sync::Semaphore::new(32),
        pages: Default::default(),
        identity: Arc::new(state.identity),
        database,
        sessions: sessions.clone(),
        limiter: std::sync::Mutex::new(super::PreAuthLimiter::new()),
        started: std::time::Instant::now(),
        host,
        descriptor: descriptor.into(),
        reserved,
    };
    tokio::select! {
        result = serve(management, Some(Arc::new(site))) => result,
        result = serve(application, None) => result,
        // A request can disappear after its blocking transaction commits but
        // before its handler acknowledges the durable disconnect.
        result = async {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                sessions.process_disconnects().await.map_err(|_|io::Error::other("disconnect processing failed"))?;
            }
        } => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn database_keeps_capacity_until_cancelled_work_finishes() {
        let db = Arc::new(Database::new(0));
        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let running = db.clone();
        let request = tokio::spawn(async move {
            running
                .run(move |value| {
                    entered.send(()).unwrap();
                    wait.recv_timeout(Duration::from_secs(5)).unwrap();
                    *value = 1;
                    Response::default()
                })
                .await
        });
        started.await.unwrap();
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        assert_eq!(db.jobs.available_permits(), 0);
        assert_eq!(
            db.run(|_| panic!("overlapping operation")).await.status(),
            503
        );
        release.send(()).unwrap();
        drop(
            timeout(Duration::from_secs(5), db.jobs.acquire())
                .await
                .unwrap()
                .unwrap(),
        );
        assert_eq!(
            db.run(|value| {
                assert_eq!(*value, 1);
                Response::default()
            })
            .await
            .status(),
            200
        );
    }

    #[tokio::test]
    async fn database_contention_never_queues_behind_session_work() {
        let db = Database::new(());
        let store = db.store.clone();
        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let session = tokio::task::spawn_blocking(move || {
            let _guard = store.lock().unwrap();
            entered.send(()).unwrap();
            wait.recv_timeout(Duration::from_secs(5)).unwrap();
        });
        started.await.unwrap();
        assert_eq!(db.run(|_| panic!("busy database")).await.status(), 503);
        release.send(()).unwrap();
        session.await.unwrap();
    }
}
