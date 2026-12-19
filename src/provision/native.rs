//! Native transport for the Bunny adapter. Only the fixed Bunny API receives the
//! scoped key. DNS answers and public readiness endpoints are untrusted.

use super::{
    ProviderError,
    bunny::{ProcessOutput, Runner},
    valid_dns_name,
};
use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::{
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    runtime::Runtime,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

const API_HOST: &str = "api.bunny.net";
const HTTPS_DEADLINE: Duration = Duration::from_secs(7);
const CERT_DEADLINE: Duration = Duration::from_secs(35);
const CONNECT_DEADLINE: Duration = Duration::from_secs(4);
const DNS_DEADLINE: Duration = Duration::from_secs(2);
const DNS_ATTEMPT: Duration = Duration::from_millis(650);
const MAX_RESPONSE: usize = 2 * 1024 * 1024;
const MAX_REQUEST: usize = 8192;
const DNS_A: u16 = 1;
const DNS_CNAME: u16 = 5;
const DNS_AAAA: u16 = 28;
const DNS_IN: u16 = 1;

pub struct NativeRunner {
    key: Zeroizing<String>,
    runtime: Runtime,
    tls: TlsConnector,
    resolvers: Vec<SocketAddr>,
}

impl NativeRunner {
    /// Construct and use this blocking runner on the provisioner's dedicated thread.
    pub fn new(key: Zeroizing<String>) -> Result<Self, ProviderError> {
        if key.len() > 512
            || !key.strip_prefix("bnyscpd_").is_some_and(|suffix| {
                !suffix.is_empty()
                    && suffix
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
            })
        {
            return Err(ProviderError::Denied);
        }
        let mut resolver_config = String::new();
        std::fs::File::open("/etc/resolv.conf")
            .and_then(|file| file.take(8192).read_to_string(&mut resolver_config))
            .map_err(|_| ProviderError::Transient)?;
        let resolvers = resolver_addresses(&resolver_config);
        if resolvers.is_empty() {
            return Err(ProviderError::Transient);
        }
        let mut tls = ClientConfig::builder_with_provider(crate::tls_config::provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| ProviderError::Denied)?
            .with_root_certificates(RootCertStore::from_iter(
                webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
            ))
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        tls.resumption = rustls::client::Resumption::disabled();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| ProviderError::Transient)?;
        Ok(Self {
            key,
            runtime,
            tls: TlsConnector::from(Arc::new(tls)),
            resolvers,
        })
    }

    fn exchange(
        &self,
        host: &str,
        request: Request<Full<Bytes>>,
        api: bool,
    ) -> Result<ProcessOutput, ProviderError> {
        let deadline = if api && request.uri().path() == "/pullzone/loadFreeCertificate" {
            CERT_DEADLINE
        } else {
            HTTPS_DEADLINE
        };
        self.runtime
            .block_on(async { timeout(deadline, self.https(host, request, api)).await })
            .map_err(|_| ProviderError::Transient)?
    }

    async fn https(
        &self,
        host: &str,
        request: Request<Full<Bytes>>,
        api: bool,
    ) -> Result<ProcessOutput, ProviderError> {
        let server_name =
            ServerName::try_from(host.to_owned()).map_err(|_| ProviderError::Denied)?;
        let socket = timeout(CONNECT_DEADLINE, async {
            let (ipv4, ipv6) = tokio::join!(
                query_dns(&self.resolvers, host, DNS_A),
                query_dns(&self.resolvers, host, DNS_AAAA)
            );
            let addresses = [ipv4, ipv6]
                .into_iter()
                .filter_map(Result::ok)
                .flat_map(|answer| answer.addresses(host))
                .filter(|address| is_public(*address))
                .take(8);
            for address in addresses {
                let connection = timeout(
                    Duration::from_millis(750),
                    TcpStream::connect(SocketAddr::new(address, 443)),
                )
                .await;
                if let Ok(Ok(stream)) = connection {
                    return self
                        .tls
                        .connect(server_name, stream)
                        .await
                        .map_err(|_| ProviderError::Transient);
                }
            }
            Err(ProviderError::Transient)
        })
        .await
        .map_err(|_| ProviderError::Transient)??;
        let (mut client, connection) = hyper::client::conn::http1::Builder::new()
            .max_headers(64)
            .max_buf_size(16384)
            .handshake(TokioIo::new(socket))
            .await
            .map_err(|_| ProviderError::Transient)?;
        let receive = async move {
            let reply = client
                .send_request(request)
                .await
                .map_err(|_| ProviderError::Transient)?;
            let status = reply.status();
            if api {
                if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
                    return Err(ProviderError::Denied);
                }
                if status.is_redirection() || reply.headers().contains_key(header::CONTENT_ENCODING)
                {
                    return Err(ProviderError::InvalidResponse);
                }
                if !status.is_success() {
                    return Err(ProviderError::Transient);
                }
                let body = Limited::new(reply.into_body(), MAX_RESPONSE)
                    .collect()
                    .await
                    .map_err(|error| {
                        if error.is::<http_body_util::LengthLimitError>() {
                            ProviderError::InvalidResponse
                        } else {
                            ProviderError::Transient
                        }
                    })?
                    .to_bytes();
                return Ok(success(body.to_vec()));
            }
            if status.is_redirection() {
                return Err(ProviderError::Transient);
            }
            Ok(success(status.as_str().as_bytes().to_vec()))
        };
        tokio::pin!(receive);
        tokio::select! {
            result = &mut receive => result,
            result = connection => {
                result.map_err(|_| ProviderError::Transient)?;
                receive.await
            }
        }
    }
}

impl Runner for NativeRunner {
    fn run(&mut self, executable: &str, args: &[&str]) -> Result<ProcessOutput, ProviderError> {
        match (executable, args) {
            ("bunny", ["api", method, path, "--profile", _, "--output", "json"]) => {
                self.exchange(API_HOST, api_request(&self.key, method, path, None)?, true)
            }
            (
                "bunny",
                [
                    "api",
                    method,
                    path,
                    "--profile",
                    _,
                    "--output",
                    "json",
                    "--body",
                    body,
                ],
            ) => self.exchange(
                API_HOST,
                api_request(&self.key, method, path, Some(body))?,
                true,
            ),
            (
                "dig",
                [
                    "-r",
                    "+time=2",
                    "+tries=1",
                    "+noall",
                    "+comments",
                    "+answer",
                    name,
                    "CNAME",
                ],
            ) => {
                let name = name
                    .strip_suffix('.')
                    .filter(|name| public_hostname(name))
                    .ok_or(ProviderError::Denied)?;
                let answer = self
                    .runtime
                    .block_on(query_dns(&self.resolvers, name, DNS_CNAME))?;
                answer.as_dig_output()
            }
            (
                "curl",
                [
                    "-q",
                    "--silent",
                    "--noproxy",
                    "*",
                    "--proto",
                    "=https",
                    "--connect-timeout",
                    "4",
                    "--max-time",
                    "7",
                    "--head",
                    "--output",
                    "/dev/null",
                    "--write-out",
                    "%{http_code}",
                    url,
                ],
            ) => {
                let host = url
                    .strip_prefix("https://")
                    .and_then(|url| url.strip_suffix('/'))
                    .filter(|host| public_hostname(host))
                    .ok_or(ProviderError::Denied)?;
                self.exchange(host, https_request(host, Method::HEAD, "/", None)?, false)
            }
            _ => Err(ProviderError::Denied),
        }
    }
}

fn success(stdout: Vec<u8>) -> ProcessOutput {
    ProcessOutput { status: 0, stdout }
}

fn public_hostname(name: &str) -> bool {
    valid_dns_name(name)
        && name
            .rsplit_once('.')
            .is_some_and(|(_, last)| last.bytes().any(|byte| byte.is_ascii_lowercase()))
}

fn positive_id(value: &str) -> bool {
    value
        .parse::<i64>()
        .is_ok_and(|id| id > 0 && id.to_string() == value)
}

fn allowed_endpoint(method: &str, path: &str, has_body: bool) -> bool {
    if let Some(hostname) = path.strip_prefix("/pullzone/loadFreeCertificate?hostname=") {
        return method == "GET" && !has_body && public_hostname(hostname);
    }
    if let Some(id) = path
        .strip_prefix("/pullzone/")
        .and_then(|rest| rest.strip_suffix("?includeCertificate=true"))
    {
        return method == "GET" && !has_body && positive_id(id);
    }
    let mut segments = path.strip_prefix('/').unwrap_or("").split('/');
    let family = segments.next();
    if !segments.next().is_some_and(positive_id) {
        return false;
    }
    let action = segments.next();
    let record_id = segments.next();
    if segments.next().is_some() {
        return false;
    }
    match (family, method, action, record_id, has_body) {
        (Some("dnszone" | "pullzone"), "GET", None, None, false)
        | (Some("dnszone"), "PUT", Some("records"), None, true)
        | (Some("pullzone"), "POST", Some("addHostname" | "setForceSSL"), None, true)
        | (Some("pullzone"), "DELETE", Some("removeHostname" | "removeCertificate"), None, true) => {
            true
        }
        (Some("dnszone"), "DELETE", Some("records"), Some(id), false) => positive_id(id),
        _ => false,
    }
}

fn api_request(
    key: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<Request<Full<Bytes>>, ProviderError> {
    if !allowed_endpoint(method, path, body.is_some())
        || body.is_some_and(|body| body.len() > MAX_REQUEST)
    {
        return Err(ProviderError::Denied);
    }
    let method = Method::from_bytes(method.as_bytes()).map_err(|_| ProviderError::Denied)?;
    let mut request = https_request(API_HOST, method, path, body)?;
    let mut key = HeaderValue::from_str(key).map_err(|_| ProviderError::Denied)?;
    key.set_sensitive(true);
    request.headers_mut().insert("accesskey", key);
    request
        .headers_mut()
        .insert(header::ACCEPT, HeaderValue::from_static("application/json"));
    Ok(request)
}

fn https_request(
    host: &str,
    method: Method,
    path: &str,
    body: Option<&str>,
) -> Result<Request<Full<Bytes>>, ProviderError> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, host)
        .header(header::CONNECTION, "close");
    if body.is_some() {
        request = request.header(header::CONTENT_TYPE, "application/json");
    }
    request
        .body(Full::new(Bytes::copy_from_slice(
            body.unwrap_or_default().as_bytes(),
        )))
        .map_err(|_| ProviderError::Denied)
}

fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => !matches!(
            address.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(address) => {
            let segments = address.segments();
            // Require global unicast and exclude special and transition prefixes.
            segments[0] & 0xe000 == 0x2000
                && !matches!(
                    segments,
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002 | 0x3fff, ..]
                )
        }
    }
}

fn resolver_addresses(config: &str) -> Vec<SocketAddr> {
    config
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            (fields.next()? == "nameserver")
                .then(|| {
                    fields
                        .next()?
                        .parse()
                        .ok()
                        .map(|ip| SocketAddr::new(ip, 53))
                })
                .flatten()
        })
        .take(3)
        .collect()
}

async fn query_dns(
    resolvers: &[SocketAddr],
    name: &str,
    kind: u16,
) -> Result<DnsAnswer, ProviderError> {
    timeout(DNS_DEADLINE, async {
        let mut id = [0; 2];
        getrandom::fill(&mut id).map_err(|_| ProviderError::Transient)?;
        let id = u16::from_be_bytes(id);
        let query = dns_question(id, name, kind);
        for &resolver in resolvers {
            let attempt = timeout(DNS_ATTEMPT, async {
                let packet = dns_exchange(resolver, &query).await?;
                parse_dns_answer(&packet, id, name, kind).ok_or(ProviderError::Transient)
            })
            .await;
            if let Ok(Ok(answer)) = attempt
                && matches!(answer.code, 0 | 3)
            {
                return Ok(answer);
            }
        }
        Err(ProviderError::Transient)
    })
    .await
    .map_err(|_| ProviderError::Transient)?
}

fn dns_question(id: u16, name: &str, kind: u16) -> Vec<u8> {
    let mut packet = Vec::with_capacity(18 + name.len());
    for field in [id, 0x0100, 1, 0, 0, 0] {
        packet.extend_from_slice(&field.to_be_bytes());
    }
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    for field in [kind, DNS_IN] {
        packet.extend_from_slice(&field.to_be_bytes());
    }
    packet
}

async fn dns_exchange(resolver: SocketAddr, query: &[u8]) -> Result<Vec<u8>, ProviderError> {
    let transient = |_| ProviderError::Transient;
    let bind = if resolver.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).await.map_err(transient)?;
    socket.connect(resolver).await.map_err(transient)?;
    socket.send(query).await.map_err(transient)?;
    let mut packet = vec![0; 513];
    let length = socket.recv(&mut packet).await.map_err(transient)?;
    if length <= 512 && packet.get(2).is_some_and(|flags| flags & 2 == 0) {
        packet.truncate(length);
        return Ok(packet);
    }
    // A truncated UDP response cannot establish existence or absence.
    let mut tcp = TcpStream::connect(resolver).await.map_err(transient)?;
    tcp.write_u16(query.len() as u16).await.map_err(transient)?;
    tcp.write_all(query).await.map_err(transient)?;
    let length = tcp.read_u16().await.map_err(transient)? as usize;
    packet.resize(length, 0);
    tcp.read_exact(&mut packet).await.map_err(transient)?;
    Ok(packet)
}

struct DnsAnswer {
    code: u16,
    records: Vec<(String, AnswerData)>,
}

enum AnswerData {
    Address(IpAddr),
    Alias(String),
    Other,
}

impl DnsAnswer {
    fn as_dig_output(&self) -> Result<ProcessOutput, ProviderError> {
        let status = match self.code {
            0 => "NOERROR",
            3 => "NXDOMAIN",
            _ => return Err(ProviderError::Transient),
        };
        let mut output = format!(";; ->>HEADER<<- opcode: QUERY, status: {status}, id: 0\n");
        for (owner, data) in &self.records {
            let AnswerData::Alias(target) = data else {
                return Err(ProviderError::Transient);
            };
            output.push_str(&format!("{owner}.\t0\tIN\tCNAME\t{target}.\n"));
        }
        Ok(success(output.into_bytes()))
    }

    fn addresses(&self, hostname: &str) -> Vec<IpAddr> {
        if self.code != 0 {
            return Vec::new();
        }
        let mut name = hostname;
        for _ in 0..16 {
            let mut address = Vec::new();
            let mut alias = None;
            for (owner, data) in &self.records {
                if owner != name {
                    continue;
                }
                match data {
                    AnswerData::Address(ip) => address.push(*ip),
                    AnswerData::Alias(target) if alias.is_none() => alias = Some(target.as_str()),
                    _ => return Vec::new(),
                }
            }
            match alias {
                Some(target) if address.is_empty() => name = target,
                None => return address,
                Some(_) => return Vec::new(),
            }
        }
        Vec::new()
    }
}

fn parse_dns_answer(packet: &[u8], id: u16, name: &str, kind: u16) -> Option<DnsAnswer> {
    let mut pos = 0;
    let actual_id = read_u16(packet, &mut pos)?;
    let flags = read_u16(packet, &mut pos)?;
    let questions = read_u16(packet, &mut pos)?;
    let answer_count = read_u16(packet, &mut pos)?;
    pos += 4; // Authority and additional sections are unused.
    if actual_id != id || flags & 0xfa00 != 0x8000 || questions != 1 || answer_count > 64 {
        return None;
    }
    if read_dns_name(packet, &mut pos)? != name
        || read_u16(packet, &mut pos)? != kind
        || read_u16(packet, &mut pos)? != DNS_IN
    {
        return None;
    }
    let mut records = Vec::new();
    for _ in 0..answer_count {
        let owner = read_dns_name(packet, &mut pos)?;
        let record_type = read_u16(packet, &mut pos)?;
        let class = read_u16(packet, &mut pos)?;
        pos += 4; // TTL is unused.
        let len = read_u16(packet, &mut pos)? as usize;
        let data = packet.get(pos..pos + len)?;
        let end = pos + len;
        let record = match (class, record_type, kind) {
            (DNS_IN, DNS_CNAME, _) => {
                let target = read_dns_name(packet, &mut pos)?;
                if pos != end {
                    return None;
                }
                AnswerData::Alias(target)
            }
            (DNS_IN, DNS_A, DNS_A) => {
                AnswerData::Address(Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?).into())
            }
            (DNS_IN, DNS_AAAA, DNS_AAAA) => {
                AnswerData::Address(Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?).into())
            }
            _ => AnswerData::Other,
        };
        pos = end;
        records.push((owner, record));
    }
    Some(DnsAnswer {
        code: flags & 0x000f,
        records,
    })
}

fn read_u16(packet: &[u8], pos: &mut usize) -> Option<u16> {
    let bytes = packet.get(*pos..*pos + 2)?.try_into().ok()?;
    *pos += 2;
    Some(u16::from_be_bytes(bytes))
}

fn read_dns_name(packet: &[u8], pos: &mut usize) -> Option<String> {
    let mut at = *pos;
    let mut resume = None;
    let mut hops = 0;
    let mut name = String::new();
    loop {
        let label_size = *packet.get(at)? as usize;
        match label_size {
            0 => {
                *pos = resume.unwrap_or(at + 1);
                return valid_dns_name(&name).then_some(name);
            }
            1..=63 if name.len() + label_size < 253 => {
                let label = std::str::from_utf8(packet.get(at + 1..at + 1 + label_size)?).ok()?;
                if label.contains('.') {
                    return None;
                }
                if !name.is_empty() {
                    name.push('.');
                }
                name.push_str(&label.to_ascii_lowercase());
                at += 1 + label_size;
            }
            192..=255 if hops < 16 => {
                let next = ((label_size & 0x3f) << 8) | *packet.get(at + 1)? as usize;
                if next >= at {
                    return None;
                }
                resume.get_or_insert(at + 2);
                at = next;
                hops += 1;
            }
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::UdpSocket as BlockingSocket, thread};

    const HOST: &str = "app.tunnel.example.com";
    const TARGET: &str = "tunnel.b-cdn.net";
    const KEY: &str = "bnyscpd_fixture";

    #[test]
    fn restricts_authentication_to_exact_bunny_requests() {
        for (method, path, body) in [
            ("GET", "/dnszone/11", None),
            ("GET", "/pullzone/27", None),
            ("GET", "/pullzone/27?includeCertificate=true", None),
            ("PUT", "/dnszone/11/records", Some("{}")),
            ("POST", "/pullzone/27/addHostname", Some("{}")),
            ("POST", "/pullzone/27/setForceSSL", Some("{}")),
            ("DELETE", "/dnszone/11/records/31", None),
            ("DELETE", "/pullzone/27/removeHostname", Some("{}")),
            ("DELETE", "/pullzone/27/removeCertificate", Some("{}")),
            (
                "GET",
                "/pullzone/loadFreeCertificate?hostname=app.tunnel.example.com",
                None,
            ),
        ] {
            let request = api_request(KEY, method, path, body).unwrap();
            assert_eq!(request.headers()[header::HOST], API_HOST);
            assert_eq!(request.uri(), path);
            assert_eq!(request.headers()["accesskey"], KEY);
            assert!(request.headers()["accesskey"].is_sensitive());
            assert!(!format!("{request:?}").contains(KEY));
        }
        for (method, path, body) in [
            ("GET", "https://example.com/dnszone/11", None),
            ("GET", "//example.com/dnszone/11", None),
            ("GET", "/dnszone/11?key=other", None),
            ("GET", "/dnszone/11/extra", None),
            ("GET", "/dnszone/0", None),
            ("GET", "/dnszone/01", None),
            ("GET", "/pullzone/27/addHostname", None),
            ("POST", "/pullzone/27/addHostname", None),
            ("GET", "/pullzone/27/setForceSSL", None),
            ("POST", "/pullzone/27/setForceSSL", None),
            ("GET", "/pullzone/27?includeCertificate=false", None),
            ("GET", "/pullzone/27?includeCertificate=true&extra=1", None),
            ("POST", "/pullzone/27?includeCertificate=true", Some("{}")),
            (
                "GET",
                "/pullzone/loadFreeCertificate?hostname=example.com&other=1",
                None,
            ),
            (
                "GET",
                "/pullzone/loadFreeCertificate?hostname=example.com%0a",
                None,
            ),
            (
                "GET",
                "/pullzone/loadFreeCertificate?hostname=127.0.0.1",
                None,
            ),
        ] {
            assert!(matches!(
                api_request(KEY, method, path, body),
                Err(ProviderError::Denied)
            ));
        }
        let probe = https_request(HOST, Method::HEAD, "/", None).unwrap();
        assert_eq!(probe.headers()[header::HOST], HOST);
        assert!(probe.headers().get("accesskey").is_none());
        for key in [
            "",
            "legacy_account_key",
            "bnyscpd_",
            "bnyscpd_fixture\r\nInjected: value",
        ] {
            assert!(matches!(
                NativeRunner::new(Zeroizing::new(key.to_owned())),
                Err(ProviderError::Denied)
            ));
        }
    }

    #[test]
    fn accepts_only_public_addresses_for_tls() {
        for blocked in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
            "2002:a9fe:a9fe::1",
        ] {
            assert!(!is_public(blocked.parse().unwrap()), "{blocked}");
        }
        for public in ["8.8.8.8", "2606:4700:4700::1111"] {
            assert!(is_public(public.parse().unwrap()), "{public}");
        }
    }

    fn dns_reply(query: &[u8], code: u8, target: Option<&str>) -> Vec<u8> {
        let mut reply = query.to_vec();
        reply[2] = 0x81;
        reply[3] = 0x80 | code;
        if let Some(target) = target {
            let wire_target = dns_question(0, target, DNS_CNAME);
            let name = &wire_target[12..wire_target.len() - 4];
            reply[7] = 1;
            // Compressed owner points to QNAME. CNAME RDATA is a full DNS name.
            reply.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60]);
            reply.extend_from_slice(&(name.len() as u16).to_be_bytes());
            reply.extend_from_slice(name);
        }
        reply
    }

    #[test]
    fn checks_dns_response_identity_and_distinguishes_name_absence() {
        let query = dns_question(42, HOST, DNS_CNAME);
        let reply = dns_reply(&query, 0, Some(TARGET));
        let answer = parse_dns_answer(&reply, 42, HOST, DNS_CNAME).unwrap();
        let text = String::from_utf8(answer.as_dig_output().unwrap().stdout).unwrap();
        assert!(text.contains("status: NOERROR,"));
        assert!(text.contains(&format!("{HOST}.\t0\tIN\tCNAME\t{TARGET}.")));
        assert!(parse_dns_answer(&reply, 43, HOST, DNS_CNAME).is_none());
        assert!(parse_dns_answer(&reply, 42, TARGET, DNS_CNAME).is_none());
        assert!(parse_dns_answer(&reply, 42, HOST, DNS_A).is_none());
        assert!(parse_dns_answer(&reply[..reply.len() - 1], 42, HOST, DNS_CNAME).is_none());
        let mut truncated = reply;
        truncated[2] |= 2;
        assert!(parse_dns_answer(&truncated, 42, HOST, DNS_CNAME).is_none());

        for (code, expected) in [(0, "NOERROR"), (3, "NXDOMAIN")] {
            let answer =
                parse_dns_answer(&dns_reply(&query, code, None), 42, HOST, DNS_CNAME).unwrap();
            let text = String::from_utf8(answer.as_dig_output().unwrap().stdout).unwrap();
            assert!(text.contains(&format!("status: {expected},")));
            assert_eq!(text.lines().count(), 1);
        }
    }

    #[test]
    fn native_runner_queries_only_the_requested_dns_name_on_its_own_thread() {
        let responder = BlockingSocket::bind("127.0.0.1:0").unwrap();
        let address = responder.local_addr().unwrap();
        responder
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let dns = thread::spawn(move || {
            let mut query = [0; 512];
            let (len, client) = responder.recv_from(&mut query).unwrap();
            let id = u16::from_be_bytes(query[..2].try_into().unwrap());
            assert_eq!(&query[..len], dns_question(id, HOST, DNS_CNAME));
            let reply = dns_reply(&query[..len], 0, Some(TARGET));
            responder.send_to(&reply, client).unwrap();
        });
        let run = thread::spawn(move || {
            let mut runner = NativeRunner::new(Zeroizing::new(KEY.to_owned())).unwrap();
            runner.resolvers = vec![address];
            let output = runner
                .run(
                    "dig",
                    &[
                        "-r",
                        "+time=2",
                        "+tries=1",
                        "+noall",
                        "+comments",
                        "+answer",
                        "app.tunnel.example.com.",
                        "CNAME",
                    ],
                )
                .unwrap();
            assert_eq!(output.status, 0);
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains(&format!("{HOST}.\t0\tIN\tCNAME\t{TARGET}.")));
        });
        let result = run.join();
        dns.join().unwrap();
        result.unwrap();
    }
}
