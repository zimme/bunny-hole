//! An upgrade belongs to the task serving the HTTP connection. No detached pump.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use http::header::{
    SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_EXTENSIONS, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_PROTOCOL,
    SEC_WEBSOCKET_VERSION,
};
use hyper::upgrade::OnUpgrade;
use std::sync::{Arc, Mutex};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

#[derive(Clone, Default)]
pub(crate) struct UpgradeSlot(Arc<Mutex<Option<Pending>>>);

struct Pending {
    viewer: OnUpgrade,
    upstream: OnUpgrade,
    _connection: ConnectionTask,
    cancel: CancelToken,
    idle: Duration,
}

impl UpgradeSlot {
    pub(crate) async fn finish(self) {
        let pending = self.0.lock().ok().and_then(|mut slot| slot.take());
        let Some(mut pending) = pending else { return };
        let forwarding = async {
            let Ok(Ok((viewer, upstream))) = timeout(pending.idle, async {
                tokio::try_join!(pending.viewer, pending.upstream)
            })
            .await
            else {
                return;
            };
            let mut a = IdleTimeout::new(TokioIo::new(viewer), pending.idle);
            let mut b = IdleTimeout::new(TokioIo::new(upstream), pending.idle);
            let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
        };
        tokio::select! {
            biased;
            _ = pending.cancel.cancelled() => {},
            _ = forwarding => {},
        }
    }
}

pub(super) struct Handshake {
    slot: UpgradeSlot,
    viewer: OnUpgrade,
    accept: String,
    protocols: Vec<String>,
}

fn one(headers: &HeaderMap, key: HeaderName) -> Result<&str, HttpError> {
    let mut values = headers.get_all(key).iter();
    let value = values
        .next()
        .and_then(|v| v.to_str().ok())
        .ok_or(HttpError::InvalidHeaders)?;
    if values.next().is_some() {
        return Err(HttpError::InvalidHeaders);
    }
    Ok(value)
}

fn upgrade_headers(headers: &HeaderMap) -> bool {
    one(headers, UPGRADE).is_ok_and(|s| s.eq_ignore_ascii_case("websocket"))
        && one(headers, CONNECTION).is_ok_and(|s| s.eq_ignore_ascii_case("upgrade"))
        && !headers.contains_key(TRANSFER_ENCODING)
        && !headers.contains_key(CONTENT_LENGTH)
}

pub(super) fn restore(headers: &mut HeaderMap) {
    headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
    // Do not negotiate compression or extension-specific frame semantics.
    headers.remove(SEC_WEBSOCKET_EXTENSIONS);
}

impl Handshake {
    pub(super) fn parse(request: &mut Request<Incoming>) -> Result<Option<Self>, HttpError> {
        let headers = request.headers();
        if !headers.contains_key(UPGRADE) {
            return Ok(None);
        }
        if request.method() != Method::GET
            || request.version() != http::Version::HTTP_11
            || !upgrade_headers(headers)
            || one(headers, SEC_WEBSOCKET_VERSION)? != "13"
            || headers.contains_key(SEC_WEBSOCKET_ACCEPT)
        {
            return Err(HttpError::InvalidRequest);
        }
        let key = one(headers, SEC_WEBSOCKET_KEY)?;
        let bytes = STANDARD
            .decode(key)
            .map_err(|_| HttpError::InvalidHeaders)?;
        if bytes.len() != 16 || STANDARD.encode(&bytes) != key {
            return Err(HttpError::InvalidHeaders);
        }
        let accept = derive_accept_key(key.as_bytes());
        let mut protocols = Vec::new();
        for field in headers.get_all(SEC_WEBSOCKET_PROTOCOL) {
            for protocol in field
                .to_str()
                .map_err(|_| HttpError::InvalidHeaders)?
                .split(',')
            {
                let name = protocol.trim();
                if HeaderName::from_bytes(name.as_bytes()).is_err() || protocols.len() >= 32 {
                    return Err(HttpError::InvalidHeaders);
                }
                protocols.push(name.to_owned());
            }
        }
        let slot = request
            .extensions_mut()
            .remove::<UpgradeSlot>()
            .ok_or(HttpError::Protocol)?;
        Ok(Some(Self {
            slot,
            viewer: hyper::upgrade::on(request),
            accept,
            protocols,
        }))
    }

    pub(super) fn accept(
        self,
        mut response: Response<Incoming>,
        task: ConnectionTask,
        cancel: CancelToken,
        idle: Duration,
    ) -> Result<Response<ProxyBody>, HttpError> {
        let headers = response.headers();
        validate_headers(headers)?;
        if !upgrade_headers(headers)
            || one(headers, SEC_WEBSOCKET_ACCEPT).ok() != Some(self.accept.as_str())
            || headers.contains_key(SEC_WEBSOCKET_EXTENSIONS)
            || (headers.contains_key(SEC_WEBSOCKET_PROTOCOL)
                && !self
                    .protocols
                    .iter()
                    .any(|p| one(headers, SEC_WEBSOCKET_PROTOCOL).ok() == Some(p.as_str())))
        {
            return Err(HttpError::Protocol);
        }
        sanitize_response_headers(response.headers_mut())?;
        restore(response.headers_mut());
        let upstream = hyper::upgrade::on(&mut response);
        let mut slot = self.slot.0.lock().map_err(|_| HttpError::Protocol)?;
        if slot.is_some() {
            return Err(HttpError::Protocol);
        }
        *slot = Some(Pending {
            viewer: self.viewer,
            upstream,
            _connection: task,
            cancel,
            idle,
        });
        let mut result = empty_response(StatusCode::SWITCHING_PROTOCOLS);
        *result.headers_mut() = response.into_parts().0.headers;
        result.headers_mut().insert(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
        Ok(result)
    }
}
