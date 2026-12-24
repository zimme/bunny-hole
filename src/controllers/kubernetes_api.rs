//! Minimal native in-cluster Kubernetes HTTPS API client.
//!
//! Reads the Pod's projected ServiceAccount token on every request so rotation
//! works automatically, validates the API server certificate against the mounted
//! cluster CA bundle, and enforces strict response size and timeout bounds.

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use bytes::Bytes;
use http::{Method, Request, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::{
    io::Read,
    net::IpAddr,
    num::NonZeroU16,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, RootCertStore,
        pki_types::{CertificateDer, ServerName},
    },
};
use zeroize::Zeroizing;

const SA_CA_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";
const SA_TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const MAX_CA_BYTES: u64 = 1024 * 1024;
const MAX_TOKEN_BYTES: u64 = 16 * 1024;
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
pub struct InClusterConfig {
    host: String,
    port: NonZeroU16,
    ca_path: PathBuf,
    token_path: PathBuf,
}

impl InClusterConfig {
    pub fn from_env() -> Result<Self, &'static str> {
        let host = std::env::var("KUBERNETES_SERVICE_HOST")
            .map_err(|_| "KUBERNETES_SERVICE_HOST is not set")?;
        let port = std::env::var("KUBERNETES_SERVICE_PORT")
            .map_err(|_| "KUBERNETES_SERVICE_PORT is not set")?
            .parse::<u16>()
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or("KUBERNETES_SERVICE_PORT is invalid")?;
        Self::new(
            host,
            port,
            PathBuf::from(SA_CA_PATH),
            PathBuf::from(SA_TOKEN_PATH),
        )
    }

    pub fn new(
        host: String,
        port: NonZeroU16,
        ca_path: PathBuf,
        token_path: PathBuf,
    ) -> Result<Self, &'static str> {
        if host.is_empty()
            || host.len() > 253
            || host
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err("invalid Kubernetes API host");
        }
        let valid_ip = host.parse::<IpAddr>().is_ok();
        let valid_dns = host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
        if !valid_ip && !valid_dns {
            return Err("invalid Kubernetes API host");
        }
        Ok(Self {
            host,
            port,
            ca_path,
            token_path,
        })
    }

    fn authority(&self) -> String {
        if self.host.contains(':') {
            if self.port.get() == 443 {
                format!("[{}]", self.host)
            } else {
                format!("[{}]:{}", self.host, self.port)
            }
        } else if self.port.get() == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

pub struct InClusterClient {
    config: InClusterConfig,
    tls: Arc<ClientConfig>,
}

impl InClusterClient {
    pub fn from_env() -> Result<Self, &'static str> {
        Self::new(InClusterConfig::from_env()?)
    }

    pub fn new(config: InClusterConfig) -> Result<Self, &'static str> {
        let roots = load_ca_roots(&config.ca_path)?;
        let tls = crate::tls_config::https_client_config(roots)
            .map_err(|_| "Kubernetes TLS configuration failed")?;
        Ok(Self {
            config,
            tls: Arc::new(tls),
        })
    }

    fn read_token(&self) -> Result<Zeroizing<String>, String> {
        let file = std::fs::File::open(&self.config.token_path)
            .map_err(|_| "Kubernetes service account token unavailable".to_owned())?;
        let mut raw = Vec::new();
        file.take(MAX_TOKEN_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|_| "failed to read Kubernetes service account token".to_owned())?;
        if raw.len() as u64 > MAX_TOKEN_BYTES {
            return Err("Kubernetes service account token exceeds size limit".to_owned());
        }
        let text = String::from_utf8(raw)
            .map_err(|_| "Kubernetes service account token is not valid UTF-8".to_owned())?;
        let token = text.trim();
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("Kubernetes service account token is invalid".to_owned());
        }
        Ok(Zeroizing::new(token.to_owned()))
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        content_type: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> Result<(u16, Value), String> {
        let token = self.read_token()?;
        let server_name = ServerName::try_from(self.config.host.clone())
            .map_err(|_| "invalid Kubernetes TLS server name".to_owned())?;
        let host = self.config.host.clone();
        let port = self.config.port.get();
        let authority = self.config.authority();
        let tls = Arc::clone(&self.tls);
        let auth_header = Zeroizing::new(format!("Bearer {}", token.as_str()));
        let method_name = method.clone();
        let uri_path = path.to_owned();
        let ctype = content_type.map(str::to_owned);
        let payload = body.unwrap_or_default();

        timeout(REQUEST_TIMEOUT, async move {
            let stream = TcpStream::connect((host.as_str(), port))
                .await
                .map_err(|_| "Kubernetes API connection failed".to_owned())?;
            let socket = TlsConnector::from(tls)
                .connect(server_name, stream)
                .await
                .map_err(|_| "Kubernetes API TLS handshake failed".to_owned())?;
            let (mut client, conn) = hyper::client::conn::http1::Builder::new()
                .max_headers(64)
                .max_buf_size(16384)
                .handshake(TokioIo::new(socket))
                .await
                .map_err(|_| "Kubernetes API HTTP handshake failed".to_owned())?;
            let mut builder = Request::builder()
                .method(method_name)
                .uri(uri_path)
                .header(header::HOST, authority)
                .header(header::AUTHORIZATION, auth_header.as_str())
                .header(header::ACCEPT, "application/json")
                .header(header::CONNECTION, "close");
            if let Some(ct) = ctype {
                builder = builder.header(header::CONTENT_TYPE, ct);
            }
            let req = builder
                .body(Full::new(Bytes::from(payload)))
                .map_err(|_| "invalid Kubernetes API request".to_owned())?;
            let receive = async move {
                let response = client
                    .send_request(req)
                    .await
                    .map_err(|_| "Kubernetes API request failed".to_owned())?;
                let status = response.status().as_u16();
                let bytes = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
                    .collect()
                    .await
                    .map_err(|_| "Kubernetes API response too large or incomplete".to_owned())?
                    .to_bytes();
                let value: Value = serde_json::from_slice(&bytes)
                    .map_err(|_| "Kubernetes API returned invalid JSON".to_owned())?;
                Ok((status, value))
            };
            tokio::pin!(receive);
            tokio::select! {
                biased;
                result = &mut receive => result,
                done = conn => match receive.await {
                    Ok(ok) => Ok(ok),
                    Err(err) => {
                        let _ = done;
                        Err(err)
                    }
                }
            }
        })
        .await
        .map_err(|_| "Kubernetes API request timed out".to_owned())?
    }

    pub async fn get_resource(&self, kind: &str, namespace: &str) -> Result<Value, String> {
        if !valid_k8s_name(namespace, 63) {
            return Err("invalid Kubernetes namespace".to_owned());
        }
        if kind == "referencegrants" {
            let v1beta1 = format!(
                "/apis/gateway.networking.k8s.io/v1beta1/namespaces/{namespace}/referencegrants"
            );
            let (status, body) = self.request(Method::GET, &v1beta1, None, None).await?;
            if status == 200 {
                return Ok(body);
            }
            if is_not_found(status, &body) {
                let v1 = format!(
                    "/apis/gateway.networking.k8s.io/v1/namespaces/{namespace}/referencegrants"
                );
                let (v1_status, v1_body) = self.request(Method::GET, &v1, None, None).await?;
                if v1_status == 200 {
                    return Ok(v1_body);
                }
                if is_not_found(v1_status, &v1_body) {
                    return Ok(json!({"items": []}));
                }
                return Err(format!("Kubernetes API returned HTTP {v1_status}"));
            }
            return Err(format!("Kubernetes API returned HTTP {status}"));
        }

        let (path, optional_crd) = match kind {
            "namespaces" => (format!("/api/v1/namespaces/{namespace}"), false),
            "services" => (format!("/api/v1/namespaces/{namespace}/services"), false),
            "gateways" => (
                format!("/apis/gateway.networking.k8s.io/v1/namespaces/{namespace}/gateways"),
                false,
            ),
            "httproutes" => (
                format!("/apis/gateway.networking.k8s.io/v1/namespaces/{namespace}/httproutes"),
                false,
            ),
            "tcproutes" => (
                format!(
                    "/apis/gateway.networking.k8s.io/v1alpha2/namespaces/{namespace}/tcproutes"
                ),
                true,
            ),
            "udproutes" => (
                format!(
                    "/apis/gateway.networking.k8s.io/v1alpha2/namespaces/{namespace}/udproutes"
                ),
                true,
            ),
            _ => return Err("unsupported Kubernetes resource kind".to_owned()),
        };
        let (status, body) = self.request(Method::GET, &path, None, None).await?;
        if status == 200 {
            return Ok(body);
        }
        if optional_crd && is_not_found(status, &body) {
            return Ok(json!({"items": []}));
        }
        Err(format!("Kubernetes API returned HTTP {status}"))
    }

    pub async fn get_gateway_class(&self, class: &str) -> Result<Value, String> {
        if !valid_k8s_name(class, 253) {
            return Err("invalid GatewayClass name".to_owned());
        }
        let path = format!("/apis/gateway.networking.k8s.io/v1/gatewayclasses/{class}");
        let (status, body) = self.request(Method::GET, &path, None, None).await?;
        if status == 200 {
            Ok(body)
        } else {
            Err(format!("Kubernetes API returned HTTP {status}"))
        }
    }

    pub async fn patch_route_status(
        &self,
        patch: &super::status::RouteStatusPatch,
    ) -> Result<Value, String> {
        if !valid_k8s_name(&patch.namespace, 63) || !valid_k8s_name(&patch.name, 253) {
            return Err("invalid Kubernetes route identity".to_owned());
        }
        let path = match patch.resource {
            "httproutes.gateway.networking.k8s.io" => format!(
                "/apis/gateway.networking.k8s.io/v1/namespaces/{}/httproutes/{}/status",
                patch.namespace, patch.name
            ),
            "tcproutes.gateway.networking.k8s.io" => format!(
                "/apis/gateway.networking.k8s.io/v1alpha2/namespaces/{}/tcproutes/{}/status",
                patch.namespace, patch.name
            ),
            "udproutes.gateway.networking.k8s.io" => format!(
                "/apis/gateway.networking.k8s.io/v1alpha2/namespaces/{}/udproutes/{}/status",
                patch.namespace, patch.name
            ),
            _ => return Err("unsupported Kubernetes route resource".to_owned()),
        };
        let encoded = serde_json::to_vec(&patch.patch)
            .map_err(|_| "failed to encode status patch".to_owned())?;
        if encoded.len() > 32 * 1024 {
            return Err("status patch exceeds size limit".to_owned());
        }
        let (status, body) = self
            .request(
                Method::PATCH,
                &path,
                Some("application/json-patch+json"),
                Some(encoded),
            )
            .await?;
        if status == 200 {
            Ok(body)
        } else {
            Err(format!(
                "Kubernetes API status patch returned HTTP {status}"
            ))
        }
    }
}

fn is_not_found(status: u16, body: &Value) -> bool {
    status == 404
        && body.get("status").and_then(Value::as_str) == Some("Failure")
        && body.get("reason").and_then(Value::as_str) == Some("NotFound")
}

fn valid_k8s_name(name: &str, max_len: usize) -> bool {
    !name.is_empty()
        && name.len() <= max_len
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
}

fn load_ca_roots(path: &Path) -> Result<RootCertStore, &'static str> {
    let file = std::fs::File::open(path).map_err(|_| "Kubernetes CA bundle unavailable")?;
    let mut raw = Vec::new();
    file.take(MAX_CA_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "failed to read Kubernetes CA bundle")?;
    if raw.len() as u64 > MAX_CA_BYTES {
        return Err("Kubernetes CA bundle exceeds size limit");
    }
    let text = std::str::from_utf8(&raw).map_err(|_| "Kubernetes CA bundle is not valid UTF-8")?;
    let mut roots = RootCertStore::empty();
    let mut remaining = text;
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let mut added = 0usize;
    while let Some(start) = remaining.find(begin) {
        let after_begin = &remaining[start + begin.len()..];
        let Some(stop) = after_begin.find(end) else {
            return Err("unterminated certificate in Kubernetes CA bundle");
        };
        let b64: String = after_begin[..stop]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = BASE64
            .decode(b64.as_bytes())
            .map_err(|_| "invalid base64 certificate in Kubernetes CA bundle")?;
        roots
            .add(CertificateDer::from(der))
            .map_err(|_| "invalid X.509 certificate in Kubernetes CA bundle")?;
        added += 1;
        remaining = &after_begin[stop + end.len()..];
    }
    if added == 0 {
        return Err("Kubernetes CA bundle contains no certificates");
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn test_temp_dir(label: &str) -> PathBuf {
        let mut raw = [0u8; 8];
        getrandom::fill(&mut raw).unwrap();
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("ch-k8s-{label}-{hex}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn der_to_pem(der: &[u8]) -> String {
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            BASE64.encode(der)
        )
    }

    #[tokio::test]
    async fn in_cluster_client_validates_ca_rotates_token_and_patches_status() {
        let dir = test_temp_dir("api");
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let ca_path = dir.join("ca.crt");
        let token_path = dir.join("token");
        std::fs::write(&ca_path, der_to_pem(cert.cert.der().as_ref())).unwrap();
        std::fs::write(&token_path, "token-v1\n").unwrap();

        let other_cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let bad_ca_path = dir.join("bad-ca.crt");
        std::fs::write(&bad_ca_path, der_to_pem(other_cert.cert.der().as_ref())).unwrap();

        let tls = crate::tls_config::server(
            &[cert.cert.der().clone()],
            &cert.signing_key.serialize_der(),
            b"http/1.1",
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = NonZeroU16::new(listener.local_addr().unwrap().port()).unwrap();
        let seen = Arc::new(Mutex::new(Vec::<(String, String, String, String)>::new()));
        let seen_srv = Arc::clone(&seen);
        let server = tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(Arc::new(tls));
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let seen_srv = Arc::clone(&seen_srv);
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let service = hyper::service::service_fn(
                        move |req: Request<hyper::body::Incoming>| {
                            let seen_srv = Arc::clone(&seen_srv);
                            async move {
                                let method = req.method().to_string();
                                let path = req.uri().path().to_owned();
                                let auth = req
                                    .headers()
                                    .get(header::AUTHORIZATION)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_owned();
                                let ct = req
                                    .headers()
                                    .get(header::CONTENT_TYPE)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_owned();
                                seen_srv
                                    .lock()
                                    .unwrap()
                                    .push((method, path.clone(), auth, ct));
                                let (status, body) = match path.as_str() {
                                    "/api/v1/namespaces/app" => {
                                        (200, json!({"metadata": {"name": "app"}}))
                                    }
                                    "/api/v1/namespaces/app/services" => {
                                        (200, json!({"items": []}))
                                    }
                                    "/apis/gateway.networking.k8s.io/v1/namespaces/app/gateways" => {
                                        (200, json!({"items": []}))
                                    }
                                    "/apis/gateway.networking.k8s.io/v1/namespaces/app/httproutes" => {
                                        (200, json!({"items": []}))
                                    }
                                    "/apis/gateway.networking.k8s.io/v1alpha2/namespaces/app/tcproutes" => {
                                        (404, json!({"status": "Failure", "reason": "NotFound"}))
                                    }
                                    "/apis/gateway.networking.k8s.io/v1alpha2/namespaces/app/udproutes" => {
                                        (403, json!({"status": "Failure", "reason": "Forbidden"}))
                                    }
                                    "/apis/gateway.networking.k8s.io/v1beta1/namespaces/app/referencegrants" => {
                                        (404, json!({"status": "Failure", "reason": "NotFound"}))
                                    }
                                    "/apis/gateway.networking.k8s.io/v1/namespaces/app/referencegrants" => {
                                        (200, json!({"items": []}))
                                    }
                                    "/apis/gateway.networking.k8s.io/v1/gatewayclasses/carrothole" => {
                                        (
                                            200,
                                            json!({"metadata": {"name": "carrothole"}, "spec": {"controllerName": crate::controllers::status::CONTROLLER_NAME}}),
                                        )
                                    }
                                    "/apis/gateway.networking.k8s.io/v1/namespaces/app/httproutes/api/status" => {
                                        (200, json!({"status": {}}))
                                    }
                                    _ => (404, json!({"status": "Failure", "reason": "NotFound"})),
                                };
                                Ok::<_, std::convert::Infallible>(
                                    http::Response::builder()
                                        .status(status)
                                        .header(header::CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from(body.to_string())))
                                        .unwrap(),
                                )
                            }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });

        // Wrong CA must be rejected.
        let bad_client = InClusterClient::new(
            InClusterConfig::new("127.0.0.1".into(), port, bad_ca_path, token_path.clone())
                .unwrap(),
        )
        .unwrap();
        assert!(bad_client.get_resource("namespaces", "app").await.is_err());

        let client = InClusterClient::new(
            InClusterConfig::new("127.0.0.1".into(), port, ca_path, token_path.clone()).unwrap(),
        )
        .unwrap();
        assert_eq!(
            client.get_resource("namespaces", "app").await.unwrap()["metadata"]["name"],
            "app"
        );
        // Optional missing CRD returns empty list; 403 fails closed.
        assert_eq!(
            client.get_resource("tcproutes", "app").await.unwrap(),
            json!({"items": []})
        );
        assert!(client.get_resource("udproutes", "app").await.is_err());
        // ReferenceGrant falls back from v1beta1 404 to v1.
        assert_eq!(
            client.get_resource("referencegrants", "app").await.unwrap(),
            json!({"items": []})
        );

        // Rotate token on disk and confirm next request uses the new token.
        std::fs::write(&token_path, "token-v2\n").unwrap();
        assert!(client.get_gateway_class("carrothole").await.is_ok());

        let patch = crate::controllers::status::RouteStatusPatch {
            resource: "httproutes.gateway.networking.k8s.io",
            namespace: "app".into(),
            name: "api".into(),
            patch: json!([{"op": "add", "path": "/status", "value": {"parents": []}}]),
        };
        assert!(client.patch_route_status(&patch).await.is_ok());

        {
            let recorded = seen.lock().unwrap();
            assert!(recorded.iter().any(|(m, p, a, _)| m == "GET"
                && p == "/api/v1/namespaces/app"
                && a == "Bearer token-v1"));
            assert!(recorded.iter().any(|(m, p, a, _)| {
                m == "GET"
                    && p == "/apis/gateway.networking.k8s.io/v1/gatewayclasses/carrothole"
                    && a == "Bearer token-v2"
            }));
            assert!(recorded.iter().any(|(m, p, a, ct)| {
                m == "PATCH"
                    && p == "/apis/gateway.networking.k8s.io/v1/namespaces/app/httproutes/api/status"
                    && a == "Bearer token-v2"
                    && ct == "application/json-patch+json"
            }));
        }

        server.abort();
        let _ = server.await;
        std::fs::remove_dir_all(dir).unwrap();
    }
}
