//! CDN-terminated HTTP/1.1 WebSocket upgrade adapter for the management host.
//!
//! The CDN owns the outer TLS connection. This adapter validates and accepts the
//! WebSocket upgrade, then retains the pinned host TLS session inside its frames.

use super::conn::{PendingConnection, PendingParts, Role, new_registry};
use super::endpoint::{export, ws_config};
use super::io::{Bounded, Ctl, FuturesToTokio, InnerTlsIo, UpgradedWsIo, WsIo};
use super::{MAX_HANDSHAKE_BYTES, ManagementAuthority, PATH, Plan, SUBPROTOCOL, WssError};
use crate::quic::StreamBudget;
use crate::transport::{CloseReason, Limits};
use bytes::Bytes;
use http::header::{self};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout_at};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role as WsRole;

pub(crate) type Upgrade =
    std::pin::Pin<Box<dyn Future<Output = Result<PendingConnection, WssError>> + Send>>;

struct UpgradeCtx {
    inner_acceptor: TlsAcceptor,
    authority: ManagementAuthority,
    limits: Limits,
    plan: Plan,
    budget: Arc<StreamBudget>,
    pending: Arc<Semaphore>,
    registry: super::conn::Registry,
}

/// Cloneable adapter for the CDN-forwarded management WSS upgrade.
#[derive(Clone)]
pub struct UpgradeAcceptor(Arc<UpgradeCtx>);

impl UpgradeAcceptor {
    /// Configure an exact management authority and the inner, pinned host TLS identity.
    pub fn new(
        authority: ManagementAuthority,
        tls: &super::ServerTls,
        limits: Limits,
        budget: Arc<StreamBudget>,
    ) -> Result<Self, WssError> {
        let plan = Plan::new(&limits)?;
        let inner_acceptor = TlsAcceptor::from(tls.inner_server_config()?);
        Ok(Self(Arc::new(UpgradeCtx {
            inner_acceptor,
            authority,
            limits,
            plan,
            budget,
            pending: Arc::new(Semaphore::new(
                super::WssOptions::default().max_pending_handshakes as usize,
            )),
            registry: new_registry(),
        })))
    }

    /// Close all upgrades owned by this adapter and wait at most the operation timeout.
    pub async fn close(&self, reason: CloseReason) {
        super::conn::close_all(&self.0.registry, reason, self.0.limits.operation_timeout()).await;
    }

    /// Validate and accept a management WSS upgrade. The returned future owns the
    /// pending slot and is bounded by the handshake deadline, including the inner TLS
    /// handshake. Dropping it aborts the upgrade and releases the slot.
    pub fn upgrade(
        &self,
        req: &mut Request<Incoming>,
    ) -> Result<(Response<Full<Bytes>>, Upgrade), WssError> {
        let accept_key = validate_upgrade(req, &self.0.authority)?;
        let slot = Arc::clone(&self.0.pending)
            .try_acquire_owned()
            .map_err(|_| WssError::Unavailable)?;
        let on_upgrade = hyper::upgrade::on(req);
        let mut response = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket")
            .header(header::SEC_WEBSOCKET_ACCEPT, accept_key)
            .header(header::SEC_WEBSOCKET_PROTOCOL, SUBPROTOCOL)
            .body(Full::new(Bytes::new()))
            .map_err(|_| WssError::Upgrade)?;
        *response.version_mut() = Version::HTTP_11;

        let ctx = Arc::clone(&self.0);
        let started = Instant::now();
        let deadline = started + ctx.limits.handshake_timeout();
        let future = async move {
            let upgraded = timeout_at(deadline, on_upgrade)
                .await
                .map_err(|_| WssError::HandshakeTimeout)?
                .map_err(|_| WssError::Upgrade)?;
            let (io, disarm) = Bounded::new(TokioIo::new(upgraded), MAX_HANDSHAKE_BYTES);
            disarm.begin_inner_tls();
            let ws = WebSocketStream::from_raw_socket(io, WsRole::Server, Some(ws_config())).await;
            let ctl = Ctl::new();
            let tls_io: UpgradedWsIo = WsIo::new(ws, Arc::clone(&ctl));
            let tls = timeout_at(deadline, ctx.inner_acceptor.accept(FuturesToTokio(tls_io)))
                .await
                .map_err(|_| WssError::HandshakeTimeout)?
                .map_err(|_| WssError::Tls)?;
            let tls = InnerTlsIo::UpgradedServer(tls);
            if tls.alpn_protocol() != Some(super::tls::ALPN_INNER) {
                return Err(WssError::Tls);
            }
            let exporter = export(&tls)?;
            disarm.disarm();
            let pending = PendingConnection::new(PendingParts {
                io: tls,
                ctl,
                exporter,
                role: Role::Server,
                limits: ctx.limits,
                plan: ctx.plan,
                host_budget: Arc::clone(&ctx.budget),
                started,
                slot: Some(slot),
                registry: Some(Arc::clone(&ctx.registry)),
            });
            Ok(pending)
        };
        Ok((response, Box::pin(future)))
    }
}

fn validate_upgrade<B>(
    req: &Request<B>,
    authority: &ManagementAuthority,
) -> Result<String, WssError> {
    if req.method() != Method::GET
        || req.version() != Version::HTTP_11
        || req.uri().scheme().is_some()
        || req.uri().authority().is_some()
        || req.uri().path() != PATH
        || req.uri().query().is_some()
        || req.headers().contains_key(header::ORIGIN)
        || req.headers().contains_key(header::TRANSFER_ENCODING)
    {
        return Err(WssError::Upgrade);
    }
    let hosts = req.headers().get_all(header::HOST);
    let mut hosts = hosts.iter();
    match (hosts.next(), hosts.next()) {
        (Some(host), None) if authority.matches_header(host.as_bytes()) => {}
        _ => return Err(WssError::Upgrade),
    }
    if req
        .headers()
        .get_all(header::CONTENT_LENGTH)
        .iter()
        .any(|v| v != "0")
    {
        return Err(WssError::Upgrade);
    }
    if !has_token(req, header::CONNECTION, "upgrade")
        || !has_token(req, header::UPGRADE, "websocket")
        || !has_subprotocol(req)
        || req
            .headers()
            .get_all(header::SEC_WEBSOCKET_VERSION)
            .iter()
            .count()
            != 1
        || req
            .headers()
            .get(header::SEC_WEBSOCKET_VERSION)
            .is_none_or(|v| v != "13")
    {
        return Err(WssError::Upgrade);
    }
    let keys = req.headers().get_all(header::SEC_WEBSOCKET_KEY);
    let mut keys = keys.iter();
    let Some(key) = keys.next() else {
        return Err(WssError::Upgrade);
    };
    if keys.next().is_some() {
        return Err(WssError::Upgrade);
    }
    let key = key.to_str().map_err(|_| WssError::Upgrade)?;
    let decoded = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, key)
        .map_err(|_| WssError::Upgrade)?;
    if decoded.len() != 16 {
        return Err(WssError::Upgrade);
    }
    Ok(derive_accept_key(key.as_bytes()))
}

fn has_token<B>(req: &Request<B>, name: http::HeaderName, expected: &str) -> bool {
    req.headers()
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case(expected))
}

fn has_subprotocol<B>(req: &Request<B>) -> bool {
    req.headers()
        .get_all(header::SEC_WEBSOCKET_PROTOCOL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim() == SUBPROTOCOL)
}

impl fmt::Debug for UpgradeAcceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UpgradeAcceptor(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request() -> Request<()> {
        Request::get(PATH)
            .header(header::HOST, "carrothole.example.test")
            .header(header::CONNECTION, "keep-alive, Upgrade")
            .header(header::UPGRADE, "websocket")
            .header(header::SEC_WEBSOCKET_VERSION, "13")
            .header(header::SEC_WEBSOCKET_PROTOCOL, SUBPROTOCOL)
            .header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
            .body(())
            .unwrap()
    }
    #[test]
    fn only_exact_non_browser_upgrades_are_accepted() {
        let authority = ManagementAuthority::parse("carrothole.example.test").unwrap();
        let valid = |r: &Request<()>| validate_upgrade(r, &authority).is_ok();
        assert!(valid(&request()));
        for (header, value) in [
            (header::ORIGIN, "https://example.test"),
            (header::HOST, "other.example.test"),
            (header::TRANSFER_ENCODING, "chunked"),
            (header::CONTENT_LENGTH, "1"),
            (header::SEC_WEBSOCKET_KEY, "YWJj"),
            (header::SEC_WEBSOCKET_PROTOCOL, "CARROTHOLE.V1"),
            (header::SEC_WEBSOCKET_VERSION, "12"),
            (header::CONNECTION, "close"),
            (header::UPGRADE, "h2c"),
        ] {
            let mut r = request();
            r.headers_mut()
                .insert(header.clone(), value.parse().unwrap());
            assert!(!valid(&r), "{header}");
        }
        let mut r = request();
        *r.uri_mut() = format!("{PATH}?q=1").parse().unwrap();
        assert!(!valid(&r));
        for h in [
            header::HOST,
            header::SEC_WEBSOCKET_KEY,
            header::SEC_WEBSOCKET_VERSION,
        ] {
            let mut r = request();
            let v = r.headers()[&h].clone();
            r.headers_mut().append(h, v);
            assert!(!valid(&r));
        }
    }
}
