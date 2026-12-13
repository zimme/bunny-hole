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

mod enrollment;
struct Management {
    state: Arc<tokio::sync::Mutex<crate::store::HostState>>,
    limiter: std::sync::Mutex<super::PreAuthLimiter>,
    started: std::time::Instant,
    host: String,
    descriptor: Bytes,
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
        || req.uri().query().is_some()
    {
        return missing();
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
    let management = TcpListener::bind(config.management_listen).await?;
    let application = TcpListener::bind(config.application_listen).await?;
    let state = tokio::task::spawn_blocking(move || {
        open_host_state(&config.state_dir, &mut OsEntropy, Duration::from_secs(2))
    })
    .await?
    .map_err(|_| io::Error::other("state initialization failed"))?;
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
    let site = Management {
        state: Arc::new(tokio::sync::Mutex::new(state)),
        limiter: std::sync::Mutex::new(super::PreAuthLimiter::new()),
        started: std::time::Instant::now(),
        host,
        descriptor: descriptor.into(),
    };
    tokio::select! {
        result = serve(management, Some(Arc::new(site))) => result,
        result = serve(application, None) => result,
    }
}
