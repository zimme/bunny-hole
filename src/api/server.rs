//! Separate HTTP origins. Only the management socket can serve discovery.
//! The edge terminates HTTPS. Never infer the public authority from proxy headers.
use crate::stream::ReliableSession;
use crate::{
    config::{HostConfig, QuicCredentials},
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
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    convert::Infallible,
    io::{self, Read},
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpListener, task::JoinSet, time::timeout};

mod application;
mod commands;
mod devices;
mod enrollment;
mod listener;
mod owner;
mod udp_listener;
use crate::wss::Upgrade;
// Static names only. Never log request bodies, identifiers or addresses.
#[derive(Debug)]
enum Event {
    Admitted,
    Disconnected,
    RouteInstalled,
    RouteStopped,
    DeviceRevoked,
    GrantRevoked,
    DisconnectsReconciled,
}
fn record(event: Event) {
    eprintln!(r#"{{"component":"host","event":"{event:?}"}}"#);
}

mod integrated;
mod metrics;
mod provision;
struct Management {
    metrics: metrics::Counters,
    provision: Option<provision::Poller>,
    wss: Option<(
        crate::wss::UpgradeAcceptor,
        tokio::sync::mpsc::Sender<Upgrade>,
    )>,
    application: Arc<application::Registry>,
    activity: Arc<devices::Activity>,
    application_enabled: bool,
    integrated: bool,
    websocket_hosts: std::collections::BTreeSet<String>,
    tcp_exposure: crate::config::PortExposure,
    udp_exposure: crate::config::PortExposure,
    udp: udp_listener::Hub,
    route_jobs: Arc<tokio::sync::Semaphore>,
    owner: Arc<crate::owner::OwnerAuthority>,
    readers: tokio::sync::Semaphore,
    pages: Arc<std::sync::Mutex<devices::Pages>>,
    route_pages: Arc<std::sync::Mutex<devices::RoutePages>>,
    identity: Arc<crate::identity::HostIdentity>,
    database: Database<crate::store::Store>,
    sessions: Arc<crate::session::SessionOwner>,
    limiter: std::sync::Mutex<super::PreAuthLimiter>,
    started: std::time::Instant,
    host: String,
    descriptor: Bytes,
    quic_discovery: Option<Bytes>,
    zone: String,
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

/// Platform container probes (e.g. Bunny Magic Containers / kubelet) send
/// `GET /healthz` or `/livez` directly to the management socket with an IP
/// literal or `localhost` `Host` header. Restrict strictly to those static
/// liveness paths on local/private peers; all other management routes still
/// require exact `site.host`.
fn is_local_health_probe(req: &Request<Incoming>, peer: std::net::IpAddr) -> bool {
    if req.method() != Method::GET
        || !matches!(req.uri().path(), "/healthz" | "/livez")
        || req.uri().query().is_some()
        || req.uri().authority().is_some()
        || req.headers().contains_key(header::TRANSFER_ENCODING)
        || req.headers().contains_key(header::CONTENT_LENGTH)
    {
        return false;
    }
    let local_peer = match peer {
        std::net::IpAddr::V4(ip) => {
            ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || (ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 64)
        }
        std::net::IpAddr::V6(ip) => ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00,
    };
    if !local_peer {
        return false;
    }
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let Some(host) = hosts.next().and_then(|h| h.to_str().ok()) else {
        return false;
    };
    if hosts.next().is_some() {
        return false;
    }
    host.parse::<std::net::IpAddr>().is_ok()
        || host.parse::<std::net::SocketAddr>().is_ok()
        || host == "localhost"
        || host
            .strip_prefix("localhost:")
            .is_some_and(|port| port.parse::<std::num::NonZeroU16>().is_ok())
}

async fn handle(
    peer: std::net::IpAddr,
    mut req: Request<Incoming>,
    management: Option<&Management>,
) -> Response<Full<Bytes>> {
    let reply = |status, mime: &'static str, body: Bytes| {
        let mut res = Response::new(Full::new(body));
        *res.status_mut() = status;
        let headers = res.headers_mut();
        headers.insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
        headers.insert(header::CONTENT_TYPE, header::HeaderValue::from_static(mime));
        headers.insert(
            header::HeaderName::from_static("x-content-type-options"),
            header::HeaderValue::from_static("nosniff"),
        );
        headers.insert(
            header::HeaderName::from_static("referrer-policy"),
            header::HeaderValue::from_static("no-referrer"),
        );
        headers.insert(
            header::HeaderName::from_static("x-frame-options"),
            header::HeaderValue::from_static("DENY"),
        );
        headers.insert(
            header::HeaderName::from_static("content-security-policy"),
            header::HeaderValue::from_static(
                "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            ),
        );
        res
    };
    let missing = || reply(StatusCode::NOT_FOUND, "text/plain", Bytes::new());
    let Some(site) = management else {
        return missing();
    };
    if is_local_health_probe(&req, peer) {
        return reply(StatusCode::OK, "text/plain", Bytes::from_static(b"ok\n"));
    }
    let mut hosts = req.headers().get_all(header::HOST).iter();
    if hosts.next().map(|h| h.as_bytes()) != Some(site.host.as_bytes())
        || hosts.next().is_some()
        || req.uri().authority().is_some()
    {
        return missing();
    }
    if req.uri().path() == crate::wss::PATH {
        let Some((acceptor, sender)) = &site.wss else {
            return missing();
        };
        let Ok(slot) = sender.try_reserve() else {
            return reply(StatusCode::SERVICE_UNAVAILABLE, "text/plain", Bytes::new());
        };
        let Ok((response, pending)) = acceptor.upgrade(&mut req) else {
            return missing();
        };
        slot.send(pending);
        return response;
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
        || path.starts_with("/api/v1/owner/route-requests/")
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
    if path == "/api/v1/owner/passkeys"
        || path == "/api/v1/owner/passkeys/add/options"
        || path == "/api/v1/owner/passkeys/add/finish"
        || (path.starts_with("/api/v1/owner/passkeys/") && path.ends_with("/remove"))
    {
        return owner::passkeys(site, req).await;
    }
    if path.starts_with("/api/v1/owner/") {
        return owner::handle(site, peer, req).await;
    }
    if req.method() == Method::POST {
        let path = req.uri().path();
        if path == "/api/v1/provision/snapshot" {
            return provision::poll(site, req).await;
        }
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
        "/.well-known/carrothole" => reply(StatusCode::OK, CONTENT_TYPE, site.descriptor.clone()),
        crate::identity::quic_discovery::PATH => match &site.quic_discovery {
            Some(bundle) => reply(
                StatusCode::OK,
                crate::identity::quic_discovery::CONTENT_TYPE,
                bundle.clone(),
            ),
            None => missing(),
        },
        "/readyz" => {
            site.database
                .run(|store| match store.schema_version() {
                    Ok(version) if version > 0 => {
                        enrollment::reply(200, serde_json::json!({"ready":true}))
                    }
                    _ => enrollment::error(503, "unavailable"),
                })
                .await
        }
        "/livez" | "/healthz" => reply(StatusCode::OK, "text/plain", Bytes::from_static(b"ok\n")),
        _ => missing(),
    }
}

async fn serve(
    listener: TcpListener,
    site: Arc<Management>,
    is_management: bool,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> io::Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        while tasks.try_join_next().is_some() {}
        if *shutdown.borrow() {
            break;
        }
        if tasks.len() >= 128 {
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = tasks.join_next() => continue,
            }
        }
        let accepted = tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => accepted,
        };
        let (socket, peer) = match accepted {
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
        let site = site.clone();
        tasks.spawn(async move {
            let upgrade = crate::http_bridge::UpgradeSlot::default();
            let slot = upgrade.clone();
            let service = service_fn(move |mut request: Request<Incoming>| {
                request.extensions_mut().insert(slot.clone());
                let site = site.clone();
                async move {
                    use http_body_util::BodyExt;
                    let response = if is_management {
                        handle(peer.ip(), request, Some(&site))
                            .await
                            .map(|body| body.map_err(|never| match never {}).boxed_unsync())
                    } else {
                        site.application.serve(request, &site.websocket_hosts).await
                    };
                    Ok::<_, Infallible>(response)
                }
            });
            let mut http = http1::Builder::new();
            http.timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(Duration::from_secs(5))
                .keep_alive(false)
                .max_headers(64)
                .max_buf_size(16384);
            let served = timeout(
                Duration::from_secs(if is_management { 5 } else { 60 }),
                http.serve_connection(TokioIo::new(socket), service)
                    .with_upgrades(),
            )
            .await;
            if let Ok(Ok(())) = served {
                upgrade.finish().await;
            }
        });
    }
    let drain = async {
        while let Some(joined) = tasks.join_next().await {
            if joined.is_err() {
                return Err(io::Error::other("HTTP request worker failed"));
            }
        }
        Ok(())
    };
    match timeout(Duration::from_secs(2), drain).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "HTTP requests did not drain",
        )),
    }
}

/// Bootstrap both sockets before accepting any requests. Keep the identity and
/// SQLite connection alive for the lifetime of the host.
pub async fn run(config: HostConfig) -> io::Result<()> {
    let mut signals = crate::shutdown::Signals::new()?;
    let host = config.management_host();
    let application_enabled = config.application_enabled();
    let domain = config.domain.clone();
    let ledger_path = config.state_dir.join("publication.sqlite3");
    let management = TcpListener::bind(config.management_listen).await?;
    let application = TcpListener::bind(config.application_listen).await?;
    let mut quic_certificate = None;
    let (sender, upgrades) = tokio::sync::mpsc::channel(16);
    let mut wss = None;
    let limits = crate::transport::Limits::default();
    let budget = crate::quic::StreamBudget::host(&limits);
    let quic = if let Some(settings) = &config.quic {
        let materials = load_quic_tls(settings, &host, budget.clone())?;
        quic_certificate = materials.certificate;
        wss = materials.upgrade.map(|acceptor| (acceptor, sender));
        Some(Arc::new(
            crate::quic::QuicListener::bind_addr(
                settings.listen,
                &materials.tls,
                limits,
                budget.clone(),
                crate::quic::QuicOptions {
                    datagrams: settings.udp.enabled(),
                    ..Default::default()
                },
            )
            .map_err(|_| io::Error::other("QUIC listener unavailable"))?,
        ))
    } else {
        None
    };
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
        "Carrothole host fingerprint {}",
        crate::identity::host_fingerprint(&state.identity.public_key())
    );
    let mut endpoints = Vec::new();
    if let Some(settings) = &config.quic {
        endpoints.push(ConnectorEndpoint {
            transport: Transport::Quic,
            authority: settings.authority.clone(),
        });
    }
    endpoints.push(ConnectorEndpoint {
        transport: Transport::Wss,
        authority: host.clone(),
    });
    let descriptor = Descriptor::new(
        &format!("https://{host}"),
        state.identity.public_key(),
        endpoints,
    )
    .and_then(|d| d.sign(&state.identity))
    .map_err(|_| io::Error::other("invalid descriptor"))?;
    let quic_discovery = match quic_certificate {
        Some(certificate) => Some(Bytes::from(
            crate::identity::quic_discovery::sign(
                &state.identity,
                &descriptor,
                &certificate,
                &format!("https://{host}"),
            )
            .ok_or_else(|| io::Error::other("invalid QUIC discovery bundle"))?,
        )),
        None => None,
    };
    // Reserve the web and transport listener ports from explicit owner grants.
    let mut udp_ports = vec![443];
    if let (Some(listener), Some(settings)) = (&quic, &config.quic) {
        udp_ports.push(
            listener
                .local_addr()
                .map_err(|_| io::Error::other("QUIC listener address unavailable"))?
                .port(),
        );
        let authority: http::uri::Authority = settings
            .authority
            .parse()
            .map_err(|_| io::Error::other("invalid QUIC authority"))?;
        udp_ports.push(authority.port_u16().unwrap_or(443));
    }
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
        udp_ports
            .into_iter()
            .filter_map(std::num::NonZeroU16::new)
            .collect(),
    );
    let reserved = if let Some(name) = config
        .quic
        .as_ref()
        .and_then(|q| q.authority.parse::<http::uri::Authority>().ok())
        .and_then(|authority| crate::policy::Hostname::parse(authority.host()).ok())
    {
        reserved.reserve_name(name)
    } else {
        reserved
    };
    let reserved = match &config.trusted_http_zone {
        Some(zone) => reserved.with_trusted_http_zone(
            crate::policy::Hostname::parse(zone)
                .map_err(|_| io::Error::other("invalid trusted HTTP zone"))?,
        ),
        None => reserved,
    };
    let provision = match config.provision_public_key {
        Some(key) if !key.matches(&state.identity.public_key()) => {
            Some(provision::Poller::new(key))
        }
        Some(_) => return Err(io::Error::other("worker key must be independent")),
        None => None,
    };
    if config.trusted_http_zone.is_some() && reserved.trusted_http_zone().is_none() {
        return Err(io::Error::other("reserved trusted HTTP zone"));
    }
    if provision.is_some() {
        eprintln!(
            "provision_host_public_key={}",
            crate::identity::hex(state.identity.public_key().as_bytes())
        );
    }
    let mut store = state.store;
    store
        .recover_routes_offline()
        .map_err(|_| io::Error::other("route recovery failed"))?;
    let database = Database::new(store);
    let sessions = Arc::new(crate::session::SessionOwner::new(
        database.store.clone(),
        Duration::from_secs(2),
        Box::new(crate::identity::SystemClock),
    ));
    sessions
        .process_disconnects()
        .await
        .map_err(|_| io::Error::other("disconnect recovery failed"))?;
    let site = Arc::new(Management {
        metrics: Default::default(),
        provision,
        wss,
        application: Default::default(),
        application_enabled,
        integrated: config.integrated.is_some(),
        activity: Default::default(),
        websocket_hosts: config.websocket_hosts,
        udp: Default::default(),
        udp_exposure: config
            .quic
            .as_ref()
            .map(|c| c.udp.clone())
            .unwrap_or_default(),
        tcp_exposure: config
            .quic
            .as_ref()
            .map(|c| c.tcp.clone())
            .unwrap_or_default(),
        route_jobs: Arc::new(tokio::sync::Semaphore::new(32)),
        zone: domain,
        owner: Arc::new(owner),
        readers: tokio::sync::Semaphore::new(32),
        pages: Default::default(),
        route_pages: Default::default(),
        identity: Arc::new(state.identity),
        database,
        sessions: sessions.clone(),
        limiter: std::sync::Mutex::new(super::PreAuthLimiter::new()),
        started: std::time::Instant::now(),
        host,
        descriptor: descriptor.into(),
        quic_discovery,
        reserved,
    });
    application::retire_disconnected(&site).await?;
    let host_authenticator = Arc::new(crate::session::HostAuthenticator::new(
        Arc::clone(&site.identity),
        Arc::clone(&sessions),
        crate::transport::Limits::default(),
        crate::session::HandshakeConfig::default(),
        config.quic.as_ref().is_some_and(|q| q.udp.enabled()),
        Box::new(OsEntropy),
    ));
    let wss_auth = host_authenticator.clone();
    let (closing, drain) = tokio::sync::watch::channel(false);
    let mut publisher = config
        .integrated
        .map(|settings| integrated::start(site.clone(), settings, ledger_path, drain.clone()))
        .transpose()?;
    let management = serve(management, site.clone(), true, drain.clone());
    let application = serve(application, site.clone(), false, drain);
    tokio::pin!(management, application);
    let result = tokio::select! {
        _ = async {
            match publisher.as_mut(){
                Some(task)=>{let _=task.await;},
                None=>std::future::pending::<()>().await,
            }
        } => {publisher=None;Err(io::Error::other("integrated publisher stopped"))},
        _ = async {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                eprintln!("{}", site.metrics.sample(sessions.active_sessions(), &budget));
            }
        } => unreachable!(),
        result=&mut management=>result,
        result=serve_upgrades(upgrades,wss_auth,site.clone()), if site.wss.is_some()=>result,
        result=&mut application=>result,
        _=signals.wait()=>{
           closing.send_replace(true);
           let (a,b)=tokio::join!(&mut management,&mut application);
           a.and(b)
        },
        result = async {
            match quic.clone() {
                Some(listener) => serve_quic(listener, host_authenticator, site.clone()).await,
                _ => std::future::pending().await,
            }
        } => result,
        // A request can disappear after its blocking transaction commits but
        // before its handler acknowledges the durable disconnect.
        result = async {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if sessions.process_disconnects().await.map_err(|_|io::Error::other("disconnect processing failed"))? > 0 {
                    record(Event::DisconnectsReconciled);
                }
                application::retire_disconnected(&site).await?;
            }
        } => result,
    };
    closing.send_replace(true);
    if let Some(task) = publisher {
        task.await
            .map_err(|_| io::Error::other("publisher join failed"))??;
    }
    if let Some((acceptor, _)) = &site.wss {
        acceptor.close(crate::transport::CloseReason::Normal).await;
    }
    let quic_result = if let Some(listener) = quic {
        listener
            .close(crate::transport::CloseReason::Normal)
            .await
            .map_err(|_| io::Error::other("QUIC listener did not drain"))
    } else {
        Ok(())
    };
    let blocked = sessions
        .shutdown(crate::transport::CloseReason::Normal)
        .await;
    if blocked != 0 {
        return Err(io::Error::other("connector sessions did not drain"));
    }
    result.and(quic_result)
}

const MAX_QUIC_CERTIFICATE_BYTES: usize = 64 * 1024;
const MAX_QUIC_KEY_BYTES: usize = 16 * 1024;

struct TransportTls {
    tls: crate::quic::ServerTls,
    certificate: Option<Vec<u8>>,
    upgrade: Option<crate::wss::UpgradeAcceptor>,
}

fn load_quic_tls(
    settings: &crate::config::QuicHostConfig,
    host: &str,
    budget: Arc<crate::quic::StreamBudget>,
) -> io::Result<TransportTls> {
    let mut upgrade = None;
    let (certificate_bytes, key, discovery_certificate) = match &settings.credentials {
        QuicCredentials::Files {
            certificate_der,
            private_key_der,
        } => (
            read_configured_der(certificate_der, false, MAX_QUIC_CERTIFICATE_BYTES)?,
            read_configured_der(private_key_der, true, MAX_QUIC_KEY_BYTES)?,
            None,
        ),
        QuicCredentials::Ephemeral => {
            let authority: http::uri::Authority = settings
                .authority
                .parse()
                .map_err(|_| io::Error::other("invalid QUIC authority"))?;
            let certified = rcgen::generate_simple_self_signed(if authority.host() == host {
                vec![host.to_owned()]
            } else {
                vec![authority.host().to_owned(), host.to_owned()]
            })
            .map_err(|_| io::Error::other("ephemeral QUIC certificate unavailable"))?;
            let certificate = certified.cert.der().to_vec();
            let key = certified.signing_key.serialize_der();
            if certificate.len() > MAX_QUIC_CERTIFICATE_BYTES || key.len() > MAX_QUIC_KEY_BYTES {
                return Err(io::Error::other(
                    "ephemeral QUIC TLS material exceeds limit",
                ));
            }
            let limits = crate::transport::Limits::default();
            let acceptor = crate::wss::ManagementAuthority::parse(host)
                .and_then(|authority| {
                    let inner =
                        crate::wss::ServerTls::from_der(vec![certificate.clone()], key.clone())?;
                    crate::wss::UpgradeAcceptor::new(authority, &inner, limits, budget)
                })
                .map_err(|_| io::Error::other("WSS transport unavailable"))?;
            upgrade = Some(acceptor);
            (certificate.clone(), key, Some(certificate))
        }
    };
    let chain = vec![certificate_bytes];
    let tls = crate::quic::ServerTls::from_der(chain, key)
        .map_err(|_| io::Error::other("invalid QUIC TLS material"))?;
    Ok(TransportTls {
        tls,
        certificate: discovery_certificate,
        upgrade,
    })
}

fn read_configured_der(
    path: &std::path::Path,
    private: bool,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    #[cfg(unix)]
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    #[cfg(not(unix))]
    let file = if private {
        crate::fs_private::open_private_file(path, false, false, false)?
    } else {
        crate::fs_private::open_nofollow_readonly(path)?
    };
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() || metadata.len() > max_bytes as u64 {
        return Err(io::Error::other("invalid QUIC DER file"));
    }
    #[cfg(unix)]
    if private
        && (metadata.mode() & 0o077 != 0
            || crate::identity::effective_uid() != Some(metadata.uid()))
    {
        return Err(io::Error::other(
            "QUIC private key permissions are not private",
        ));
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(max_bytes as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err(io::Error::other("invalid QUIC DER file"));
    }
    Ok(bytes)
}

async fn serve_upgrades(
    mut upgrades: tokio::sync::mpsc::Receiver<Upgrade>,
    auth: Arc<crate::session::HostAuthenticator>,
    site: Arc<Management>,
) -> io::Result<()> {
    let mut workers = JoinSet::new();
    loop {
        tokio::select! {
            pending = upgrades.recv(), if workers.len() < 128 => {
                let Some(pending) = pending else { return Ok(()) };
                let auth = auth.clone();
                let site = site.clone();
                workers.spawn(async move {
                    let Ok(connection) = pending.await else { return };
                    if let Ok((session,control,handle))=crate::session::accept_wss(&auth,connection).await {
                        serve_authenticated(session,control,handle,site).await;
                    }
                });
            }
            joined = workers.join_next(), if !workers.is_empty() => {
                if joined.is_some_and(|result|result.is_err()) {
                    return Err(io::Error::other("WSS worker failed"));
                }
            }
        }
    }
}

async fn serve_quic(
    listener: Arc<crate::quic::QuicListener>,
    auth: Arc<crate::session::HostAuthenticator>,
    site: Arc<Management>,
) -> io::Result<()> {
    let mut sessions = JoinSet::new();
    loop {
        tokio::select! {
            pending = listener.accept(), if sessions.len() < 128 => match pending {
                Ok(pending) => {
                    let auth = Arc::clone(&auth);
                    let site=site.clone();
                    sessions.spawn(async move {
                        if let Ok((session, control, handle)) = crate::session::accept_quic(&auth, pending).await {
                            serve_authenticated(session, control, handle,site).await;
                        }
                    });
                }
                Err(crate::quic::QuicError::Closed) => return Ok(()),
                Err(_) => return Err(io::Error::other("QUIC accept failed")),
            },
            joined = sessions.join_next(), if !sessions.is_empty() => {
                if joined.is_some_and(|result| result.is_err()) {
                    return Err(io::Error::other("QUIC session worker failed"));
                }
            }
        }
    }
}

/// Run authenticated heartbeats and route dispatch for one session generation.
async fn serve_authenticated<S: ReliableSession + 'static>(
    session: S,
    mut control: S::Stream,
    handle: crate::session::SessionHandle,
    site: Arc<Management>,
) {
    let handle = Arc::new(handle);
    let session = Arc::new(session);
    record(Event::Admitted);
    let mut routes = listener::Routes::default();
    let mut cancelled = handle.token();
    let reason = tokio::select! {
        biased;
        reason = cancelled.cancelled() => reason,
        reason = session.closed() => reason,
        reason = crate::session::heartbeat::respond(&mut control) => reason,
        _ = site.udp.receive(session.as_ref(), &handle) => crate::transport::CloseReason::Unavailable,
        reason = commands::serve(session.clone(), site.clone(), handle.clone(), &mut routes) => reason,
    };
    handle.finish();
    record(Event::Disconnected);
    site.metrics.closed(reason);
    drop(control);
    routes.shutdown(reason).await;
    let _ = session.close(reason).await;
    let database = site.database.store.clone();
    let enrollment = *handle.enrollment();
    let generation = handle.generation().get();
    let _ = tokio::task::spawn_blocking(move || {
        if let Ok(mut store) = database.lock() {
            let _ = store.take_routes_offline(&enrollment, Some(generation));
        }
    })
    .await;
    drop(handle);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn private_der_requires_owner_only_regular_files() {
        use std::os::unix::fs::PermissionsExt;
        let mut random = [0; 12];
        getrandom::fill(&mut random).unwrap();
        let dir = std::env::temp_dir().join(crate::identity::hex(&random));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("fixture");
        std::fs::write(&path, b"test").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_configured_der(&path, true, 10).is_err());
        assert_eq!(read_configured_der(&path, false, 10).unwrap(), b"test");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_configured_der(&path, true, 3).is_err());
        let link = dir.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(read_configured_der(&link, true, 10).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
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
