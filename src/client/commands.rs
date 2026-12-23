//! One bounded request and one reply per connector-initiated stream.
//! Enrollment and device are deliberately absent. Only the admitted session supplies them.
use crate::{
    cli::{Intent, Protocol, RouteTarget},
    identity::OsEntropy,
    policy::*,
    stream::ReliableSession,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    io,
    num::{NonZeroU16 as Port, NonZeroU64},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, timeout};

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "command", deny_unknown_fields)]
pub(crate) enum Command {
    StartV1 {
        request: String,
    },
    AttachHttpV1 {
        request: String,
        hostname: String,
        local: Port,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        private_ip: Option<std::net::Ipv4Addr>,
    },
    ReplaceHttpV1 {
        predecessor: String,
        operation: String,
        local: Port,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        private_ip: Option<std::net::Ipv4Addr>,
        name: String,
        expected_zone: String,
    },
    StageReplaceHttpV1 {
        predecessor: String,
        operation: String,
        local: Port,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        private_ip: Option<std::net::Ipv4Addr>,
        name: String,
        expected_zone: String,
    },
    CommitReplaceHttpV1 {
        predecessor: String,
        request: String,
        operation: String,
        hostname: String,
        local: Port,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        private_ip: Option<std::net::Ipv4Addr>,
    },
    AttachTcpV1 {
        request: String,
        public: Port,
        local: Port,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        private_ip: Option<std::net::Ipv4Addr>,
    },
    HttpV1 {
        operation: String,
        local: Port,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        private_ip: Option<std::net::Ipv4Addr>,
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_zone: Option<String>,
        persistent: bool,
    },
    TcpV1 {
        operation: String,
        local: Port,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        private_ip: Option<std::net::Ipv4Addr>,
        public: Option<Port>,
        persistent: bool,
    },
    UdpV1 {
        operation: String,
        local: Port,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        private_ip: Option<std::net::Ipv4Addr>,
        public: Option<Port>,
        persistent: bool,
    },
    RenewV1 {
        request: String,
    },
    AttachUdpV1 {
        request: String,
        public: Port,
        local: Port,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        private_ip: Option<std::net::Ipv4Addr>,
    },
    ReleaseV1 {
        request: String,
    },
    QueryV1 {
        request: String,
    },
}

#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub(crate) enum Publication {
    Pending,
    Blocked,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TunnelSummary {
    pub number: u64,
    pub request_id: String,
    pub state: String,
    pub binding: String,
    pub local: String,
    pub persistent: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "ipc", deny_unknown_fields)]
pub(crate) enum IpcCommand {
    Wire(Command),
    List,
    StartByNumber { number: NonZeroU64 },
    QueryByNumber { number: NonZeroU64 },
    ReleaseByNumber { number: NonZeroU64 },
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(tag = "ipcReply", deny_unknown_fields)]
pub(crate) enum IpcReply {
    Wire {
        reply: Reply,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        number: Option<u64>,
    },
    List {
        tunnels: Vec<TunnelSummary>,
    },
    UnknownTunnel {
        number: u64,
    },
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(tag = "reply", deny_unknown_fields)]
pub(crate) enum Reply {
    ServingV1 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        publication: Option<Publication>,
        request: String,
        hostname: String,
        seconds: u64,
    },
    ListeningV1 {
        request: String,
        public: Port,
        seconds: u64,
    },
    DatagramV1 {
        request: String,
        public: Port,
        seconds: u64,
    },
    RenewedV1 {
        request: String,
        seconds: u64,
    },
    RequestV1 {
        request: String,
        binding: String,
        status: Decision,
    },
    RefusedV1,
    BusyV1,
}

#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq)]
pub(crate) enum Decision {
    Awaiting,
    Approved,
    Released,
    Denied,
    Expired,
    Revoked,
}

impl IpcCommand {
    fn from_intent(intent: Intent) -> Result<Self, &'static str> {
        match intent {
            Intent::List => Ok(Self::List),
            Intent::Start {
                target: RouteTarget::Number(number),
            } => Ok(Self::StartByNumber { number }),
            Intent::RouteStatus {
                target: RouteTarget::Number(number),
            } => Ok(Self::QueryByNumber { number }),
            Intent::Stop {
                target: RouteTarget::Number(number),
            } => Ok(Self::ReleaseByNumber { number }),
            other => Command::from_intent(other).map(Self::Wire),
        }
    }
}

impl Command {
    fn from_intent(intent: Intent) -> Result<Self, &'static str> {
        match intent {
            Intent::Publish {
                protocol,
                target,
                name,
                public_port,
                persistent,
            } => {
                let operation = OperationId::random(&mut OsEntropy)
                    .map_err(|_| "entropy unavailable")?
                    .to_string();
                let local = target.local_port;
                Ok(match protocol {
                    Protocol::Http => Self::HttpV1 {
                        operation,
                        private_ip: None,
                        local,
                        name,
                        expected_zone: None,
                        persistent,
                    },
                    Protocol::Tcp => Self::TcpV1 {
                        operation,
                        private_ip: None,
                        local,
                        public: public_port,
                        persistent,
                    },
                    Protocol::Udp => Self::UdpV1 {
                        operation,
                        private_ip: None,
                        local,
                        public: public_port,
                        persistent,
                    },
                })
            }
            Intent::Start {
                target: RouteTarget::Request(request),
            } if RequestId::parse(&request).is_some() => Ok(Self::StartV1 { request }),
            Intent::RouteStatus {
                target: RouteTarget::Request(request),
            } if RequestId::parse(&request).is_some() => Ok(Self::QueryV1 { request }),
            Intent::Stop {
                target: RouteTarget::Request(request),
            } if RequestId::parse(&request).is_some() => Ok(Self::ReleaseV1 { request }),
            _ => Err("expected a route command or request ID"),
        }
    }

    fn checked_private_ip(&self) -> Option<Option<std::net::Ipv4Addr>> {
        let (ip, persistent, exact) = match self {
            Self::HttpV1 {
                private_ip,
                persistent,
                name,
                expected_zone,
                ..
            } => (
                *private_ip,
                *persistent,
                name.is_some() && expected_zone.is_some(),
            ),
            Self::ReplaceHttpV1 { private_ip, .. }
            | Self::StageReplaceHttpV1 { private_ip, .. } => (*private_ip, true, true),
            Self::TcpV1 {
                private_ip,
                persistent,
                public,
                ..
            }
            | Self::UdpV1 {
                private_ip,
                persistent,
                public,
                ..
            } => (*private_ip, *persistent, public.is_some()),
            _ => return None,
        };
        if let Some(address) = ip
            && (!address.is_private() || !persistent || !exact)
        {
            return None;
        }
        Some(ip)
    }

    pub(crate) fn spec(self, zone: &str) -> Option<(OperationId, RouteSpec)> {
        let private_ip = self.checked_private_ip()?;
        let ip = private_ip.unwrap_or(std::net::Ipv4Addr::LOCALHOST);
        let (operation, public, destination, persistent) = match self {
            Self::HttpV1 {
                operation,
                private_ip: _,
                local,
                name,
                persistent,
                expected_zone,
            } => {
                if expected_zone
                    .as_deref()
                    .is_some_and(|expected| expected != zone)
                {
                    return None;
                }
                let host = match name {
                    Some(name) if !name.contains('.') => {
                        Some(Hostname::parse(&format!("{name}.{zone}")).ok()?)
                    }
                    Some(_) => return None,
                    None => None,
                };
                (
                    operation,
                    PublicRequest::Http(host),
                    Destination::Http((ip, local.get()).into()),
                    persistent,
                )
            }
            Self::TcpV1 {
                operation,
                private_ip: _,
                local,
                public,
                persistent,
            } => (
                operation,
                PublicRequest::Tcp(public),
                Destination::Tcp((ip, local.get()).into()),
                persistent,
            ),
            Self::UdpV1 {
                operation,
                private_ip: _,
                local,
                public,
                persistent,
            } => (
                operation,
                PublicRequest::Udp(public),
                Destination::Udp((ip, local.get()).into()),
                persistent,
            ),
            _ => return None,
        };
        Some((
            OperationId::parse(&operation)?,
            RouteSpec {
                public,
                destination,
                persistent,
                private_network: private_ip.is_some(),
                lifetime: 3600,
            },
        ))
    }
}

impl From<RouteRequestView> for Reply {
    fn from(view: RouteRequestView) -> Self {
        let binding = match view.public {
            PublicBinding::Http(h) => format!("https://{}", h.as_str()),
            PublicBinding::Tcp(p) => format!("tcp/{p}"),
            PublicBinding::Udp(p) => format!("udp/{p}"),
        };
        let status = match view.status {
            RequestStatus::Awaiting => Decision::Awaiting,
            RequestStatus::Approved => Decision::Approved,
            RequestStatus::Released => Decision::Released,
            RequestStatus::Denied => Decision::Denied,
            RequestStatus::Expired => Decision::Expired,
            RequestStatus::Revoked => Decision::Revoked,
        };
        Self::RequestV1 {
            request: view.id.to_string(),
            binding,
            status,
        }
    }
}

pub(crate) async fn write<S: AsyncWriteExt + Unpin, T: Serialize>(
    s: &mut S,
    value: &T,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > 4096 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    s.write_all(&bytes).await?;
    s.shutdown().await
}

pub(crate) async fn read<S: AsyncReadExt + Unpin, T: serde::de::DeserializeOwned>(
    s: &mut S,
) -> io::Result<T> {
    let mut body = Vec::new();
    s.take(4097).read_to_end(&mut body).await?;
    if body.len() > 4096 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(serde_json::from_slice(&body)?)
}

async fn exchange(session: &impl ReliableSession, cmd: &Command) -> io::Result<Reply> {
    with_read_retry(cmd, || exchange_once(session, cmd)).await
}

// The caller bounds the entire exchange, including delays, by one deadline.
// A lost response is never permission to replay an operation.
async fn with_read_retry<F: Future<Output = io::Result<Reply>>>(
    cmd: &Command,
    mut send: impl FnMut() -> F,
) -> io::Result<Reply> {
    let mut reply = send().await?;
    if matches!(cmd, Command::QueryV1 { .. }) {
        for delay in [50, 150] {
            if !matches!(reply, Reply::BusyV1) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(delay)).await;
            reply = send().await?;
        }
    }
    Ok(reply)
}

async fn exchange_once(session: &impl ReliableSession, cmd: &Command) -> io::Result<Reply> {
    let mut stream = session
        .open()
        .await
        .map_err(|_| io::ErrorKind::NotConnected)?;
    write(&mut stream, cmd).await?;
    read(&mut stream).await
}

// A host response cannot create a destination. The local connector remembers
// only exact bindings requested by an authenticated local caller.
mod journal;
#[derive(Clone)]
struct LocalRoute {
    source: Command,
    binding: String,
    attach: Command,
    persistent: bool,
    resume: bool,
    retry_at: Instant,
    until: Instant,
}

pub(crate) struct LocalRoutes {
    routes: HashMap<RequestId, LocalRoute>,
    numbers: HashMap<RequestId, u64>,
    next_number: u64,
    journal: Option<journal::Journal>,
}

impl Default for LocalRoutes {
    fn default() -> Self {
        Self {
            routes: HashMap::new(),
            numbers: HashMap::new(),
            next_number: 1,
            journal: None,
        }
    }
}

fn format_local_endpoint(ip: Option<std::net::Ipv4Addr>, port: Port) -> String {
    match ip {
        Some(addr) if addr != std::net::Ipv4Addr::LOCALHOST => format!("{addr}:{port}"),
        _ => format!(":{port}"),
    }
}

impl LocalRoutes {
    fn assign_number(&mut self, id: RequestId) -> u64 {
        if let Some(&number) = self.numbers.get(&id) {
            return number;
        }
        let number = self.next_number.max(1);
        self.next_number = number.saturating_add(1);
        self.numbers.insert(id, number);
        number
    }

    fn number_of(&self, id: &RequestId) -> Option<u64> {
        self.numbers.get(id).copied()
    }

    fn forget_number(&mut self, id: &RequestId) -> Option<u64> {
        self.numbers.remove(id)
    }

    fn prune(&mut self, registry: &super::relay::Registry) {
        let now = Instant::now();
        self.routes.retain(|_, route| route.until > now);
        self.numbers
            .retain(|id, _| self.routes.contains_key(id) || registry.is_active(id));
    }

    fn resolve_number(
        &mut self,
        number: u64,
        registry: &super::relay::Registry,
    ) -> Option<RequestId> {
        self.prune(registry);
        self.numbers
            .iter()
            .find_map(|(id, &n)| (n == number).then_some(*id))
    }

    fn list(&mut self, registry: &super::relay::Registry) -> Vec<TunnelSummary> {
        let now = Instant::now();
        self.routes.retain(|_, route| route.until > now);
        let active = registry.active_snapshot();
        let active_map: HashMap<RequestId, super::relay::ActiveRegistration> =
            active.into_iter().map(|entry| (entry.id, entry)).collect();
        self.numbers
            .retain(|id, _| self.routes.contains_key(id) || active_map.contains_key(id));
        let mut all_ids: Vec<RequestId> = self
            .routes
            .keys()
            .chain(active_map.keys())
            .copied()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        all_ids.sort_by_key(ToString::to_string);
        for &id in &all_ids {
            self.assign_number(id);
        }
        let mut summaries = Vec::with_capacity(all_ids.len());
        for id in all_ids {
            let number = self.numbers[&id];
            if let Some(entry) = active_map.get(&id) {
                let (state, binding) = if let Some(ref hostname) = entry.hostname {
                    let state = match entry.publication {
                        None => "serving",
                        Some(Publication::Pending) => "publishing",
                        Some(Publication::Blocked) => "blocked",
                    };
                    (state, format!("https://{hostname}"))
                } else if entry.udp {
                    ("listening", format!("udp/{}", entry.public))
                } else {
                    ("listening", format!("tcp/{}", entry.public))
                };
                let persistent = self.routes.get(&id).is_some_and(|r| r.persistent);
                summaries.push(TunnelSummary {
                    number,
                    request_id: id.to_string(),
                    state: state.to_owned(),
                    binding,
                    local: match Port::new(entry.local.port()) {
                        Some(port) => format_local_endpoint(Some(*entry.local.ip()), port),
                        None => entry.local.to_string(),
                    },
                    persistent,
                });
            } else if let Some(route) = self.routes.get(&id) {
                let (local, private_ip) = match &route.attach {
                    Command::AttachHttpV1 {
                        local, private_ip, ..
                    }
                    | Command::AttachTcpV1 {
                        local, private_ip, ..
                    }
                    | Command::AttachUdpV1 {
                        local, private_ip, ..
                    } => (Some(*local), *private_ip),
                    _ => (None, None),
                };
                let local = local
                    .map(|port| format_local_endpoint(private_ip, port))
                    .unwrap_or_default();
                summaries.push(TunnelSummary {
                    number,
                    request_id: id.to_string(),
                    state: if route.resume {
                        "reconnecting"
                    } else {
                        "pending"
                    }
                    .to_owned(),
                    binding: route.binding.clone(),
                    local,
                    persistent: route.persistent,
                });
            }
        }
        summaries.sort_by_key(|summary| summary.number);
        summaries
    }

    fn start(
        &mut self,
        expected: &str,
        id: RequestId,
        binding: &str,
        now: Instant,
    ) -> Option<&mut LocalRoute> {
        if RequestId::parse(expected) != Some(id) {
            return None;
        }
        let route = self.routes.get_mut(&id)?;
        (route.until > now && route.matches_binding(binding)).then_some(route)
    }
}

impl LocalRoute {
    fn new(command: &Command, request: &str, binding: &str, management: &str) -> Option<Self> {
        let private_ip = command.checked_private_ip()?;
        let (attach, persistent) = match command {
            Command::HttpV1 {
                name,
                local,
                persistent,
                expected_zone,
                ..
            } => {
                let origin: http::Uri = management.parse().ok()?;
                let zone = origin.host()?.strip_prefix("carrothole.")?;
                let hostname = binding.strip_prefix("https://")?;
                if Hostname::parse(hostname).ok()?.as_str() != hostname {
                    return None;
                }
                let (label, suffix) = hostname.split_once('.')?;
                let delegated = !persistent
                    && name.is_some()
                    && expected_zone.is_none()
                    && suffix
                        .split_once('.')
                        .is_some_and(|(_, parent)| parent == zone);
                if (suffix != zone && !delegated) || name.as_ref().is_some_and(|name| name != label)
                {
                    return None;
                }
                (
                    Command::AttachHttpV1 {
                        request: request.into(),
                        hostname: hostname.into(),
                        private_ip,
                        local: *local,
                    },
                    *persistent,
                )
            }
            Command::TcpV1 {
                public,
                local,
                persistent,
                ..
            } => {
                let bound = binding.strip_prefix("tcp/")?.parse::<Port>().ok()?;
                if public.is_some_and(|public| public != bound) || bound.get() < 1024 {
                    return None;
                }
                (
                    Command::AttachTcpV1 {
                        request: request.into(),
                        public: bound,
                        private_ip,
                        local: *local,
                    },
                    *persistent,
                )
            }
            Command::UdpV1 {
                public,
                local,
                persistent,
                ..
            } => {
                let bound = binding.strip_prefix("udp/")?.parse::<Port>().ok()?;
                if public.is_some_and(|public| public != bound) || bound.get() < 1024 {
                    return None;
                }
                (
                    Command::AttachUdpV1 {
                        request: request.into(),
                        public: bound,
                        private_ip,
                        local: *local,
                    },
                    *persistent,
                )
            }
            _ => return None,
        };
        let until = Instant::now() + Duration::from_secs(if persistent { 3600 } else { 300 });
        Some(Self {
            source: command.clone(),
            binding: binding.into(),
            attach,
            persistent,
            resume: false,
            retry_at: Instant::now(),
            until,
        })
    }

    fn matches_binding(&self, binding: &str) -> bool {
        match &self.attach {
            Command::AttachHttpV1 { hostname, .. } => binding == format!("https://{hostname}"),
            Command::AttachTcpV1 { public, .. } => binding == format!("tcp/{public}"),
            Command::AttachUdpV1 { public, .. } => binding == format!("udp/{public}"),
            _ => false,
        }
    }
}

async fn attach(
    session: &impl ReliableSession,
    registry: &super::relay::Registry,
    id: RequestId,
    route: &LocalRoute,
) -> Option<Reply> {
    let (local, public, hostname, udp) = match &route.attach {
        Command::AttachHttpV1 {
            hostname, local, ..
        } => (*local, Port::new(80)?, Some(hostname.clone()), false),
        Command::AttachTcpV1 { public, local, .. } => (*local, *public, None, false),
        Command::AttachUdpV1 { public, local, .. } => (*local, *public, None, true),
        _ => return None,
    };
    let started = Instant::now();
    let private_ip = route.source.checked_private_ip()?;
    let remembered = if udp {
        session.datagrams().is_some()
            && if private_ip.is_some() {
                registry.remember_udp_at(id, local, public, private_ip)
            } else {
                registry.remember_udp(id, local, public)
            }
    } else if private_ip.is_some() {
        registry.remember_at(id, local, public, hostname.clone(), private_ip)
    } else {
        registry.remember(id, local, public, hostname.clone())
    };
    if !remembered {
        return None;
    }
    let reply = timeout(Duration::from_secs(2), exchange(session, &route.attach)).await;
    let valid_seconds = match &reply {
        Ok(Ok(Reply::ServingV1 {
            request,
            hostname: bound,
            seconds,
            ..
        })) if RequestId::parse(request) == Some(id) && hostname.as_ref() == Some(bound) => {
            Some(*seconds)
        }
        Ok(Ok(Reply::ListeningV1 {
            request,
            public: bound,
            seconds,
        })) if RequestId::parse(request) == Some(id)
            && !udp
            && hostname.is_none()
            && *bound == public =>
        {
            Some(*seconds)
        }
        Ok(Ok(Reply::DatagramV1 {
            request,
            public: bound,
            seconds,
        })) if RequestId::parse(request) == Some(id) && udp && *bound == public => Some(*seconds),
        _ => None,
    };
    if valid_seconds.is_some_and(|seconds| registry.renew(&id, started, seconds)) {
        if let Ok(Ok(Reply::ServingV1 { publication, .. })) = &reply {
            registry.set_publication(&id, *publication);
        }
        return reply.ok()?.ok();
    }
    registry.forget(&id);
    None
}

fn next_restore<'a>(
    routes: &'a mut LocalRoutes,
    registry: &super::relay::Registry,
    now: Instant,
) -> Option<(RequestId, &'a mut LocalRoute)> {
    routes.routes.retain(|_, r| r.until > now);
    let (id, route) = routes
        .routes
        .iter_mut()
        .filter(|(id, r)| r.resume && r.retry_at <= now && !registry.is_active(id))
        .min_by_key(|(_, r)| r.retry_at)?;
    // Bound a failed restoration to one route per tick. Other routes, local
    // calls and lease renewals must still make progress on this session.
    route.retry_at = now + Duration::from_secs(5);
    Some((*id, route))
}

async fn restore(
    session: &impl ReliableSession,
    registry: &super::relay::Registry,
    routes: &mut LocalRoutes,
) {
    if let Some((id, route)) = next_restore(routes, registry, Instant::now()) {
        let command = Command::QueryV1 {
            request: id.to_string(),
        };
        if let Ok(Ok(Reply::RequestV1 {
            request,
            binding,
            status,
        })) = timeout(Duration::from_secs(2), exchange(session, &command)).await
            && RequestId::parse(&request) == Some(id)
            && route.matches_binding(&binding)
        {
            match status {
                Decision::Approved if route.until > Instant::now() => {
                    let _ = attach(session, registry, id, route).await;
                }
                Decision::Expired | Decision::Revoked | Decision::Denied | Decision::Released => {
                    route.resume = false;
                }
                Decision::Approved | Decision::Awaiting => {}
            }
        }
    }
}

async fn renew_due(session: &impl ReliableSession, registry: &super::relay::Registry) {
    for id in registry.due(Instant::now()) {
        let started = Instant::now();
        let command = Command::RenewV1 {
            request: id.to_string(),
        };
        let reply = timeout(Duration::from_secs(2), exchange(session, &command))
            .await
            .ok()
            .and_then(Result::ok);
        finish_renewal(registry, id, started, reply);
    }
}

fn finish_renewal(
    registry: &super::relay::Registry,
    id: RequestId,
    started: Instant,
    reply: Option<Reply>,
) {
    match reply {
        // Busy is only emitted before the store operation. The existing
        // deadline is unchanged and the next tick can try again.
        Some(Reply::BusyV1) => {}
        Some(Reply::RenewedV1 { request, seconds })
            if RequestId::parse(&request) == Some(id) && registry.renew(&id, started, seconds) => {}
        _ => registry.forget(&id),
    }
}

async fn relay_call(
    session: &impl ReliableSession,
    registry: &super::relay::Registry,
    management: &str,
    routes: &mut LocalRoutes,
    call: super::ipc::Call,
) {
    if call.reply.is_closed() {
        return;
    }
    let command = match call.command {
        IpcCommand::List => {
            let tunnels = routes.list(registry);
            let _ = call.reply.send(IpcReply::List { tunnels });
            return;
        }
        IpcCommand::StartByNumber { number } => {
            let Some(id) = routes.resolve_number(number.get(), registry) else {
                let _ = call.reply.send(IpcReply::UnknownTunnel {
                    number: number.get(),
                });
                return;
            };
            Command::StartV1 {
                request: id.to_string(),
            }
        }
        IpcCommand::QueryByNumber { number } => {
            let Some(id) = routes.resolve_number(number.get(), registry) else {
                let _ = call.reply.send(IpcReply::UnknownTunnel {
                    number: number.get(),
                });
                return;
            };
            Command::QueryV1 {
                request: id.to_string(),
            }
        }
        IpcCommand::ReleaseByNumber { number } => {
            let Some(id) = routes.resolve_number(number.get(), registry) else {
                let _ = call.reply.send(IpcReply::UnknownTunnel {
                    number: number.get(),
                });
                return;
            };
            Command::ReleaseV1 {
                request: id.to_string(),
            }
        }
        IpcCommand::Wire(cmd) => cmd,
    };
    if matches!(
        command,
        Command::AttachHttpV1 { .. }
            | Command::AttachTcpV1 { .. }
            | Command::AttachUdpV1 { .. }
            | Command::StageReplaceHttpV1 { .. }
            | Command::CommitReplaceHttpV1 { .. }
            | Command::RenewV1 { .. }
    ) {
        return;
    }
    if let Command::ReplaceHttpV1 {
        predecessor,
        operation,
        local,
        private_ip,
        name,
        expected_zone,
    } = command
    {
        let (reply, number) = replace_http_call(
            session,
            registry,
            management,
            routes,
            predecessor,
            operation,
            local,
            private_ip,
            name,
            expected_zone,
        )
        .await;
        let _ = call.reply.send(IpcReply::Wire { reply, number });
        return;
    }
    if matches!(command, Command::UdpV1 { .. }) && session.datagrams().is_none() {
        let _ = call.reply.send(IpcReply::Wire {
            reply: Reply::RefusedV1,
            number: None,
        });
        return;
    }
    routes.prune(registry);
    let mut released_number = None;
    let outbound = match &command {
        Command::StartV1 { request } => Command::QueryV1 {
            request: request.clone(),
        },
        Command::ReleaseV1 { request } => {
            if let Some(id) = RequestId::parse(request) {
                released_number = routes.forget_number(&id);
                // A failed or uncertain stop must not resume after reconnect.
                if routes.routes.remove(&id).is_some_and(|r| r.persistent) && routes.save().is_err()
                {
                    registry.forget(&id);
                    // Still fence the remote lease, but never acknowledge an uncertain stop.
                    let _ = timeout(Duration::from_secs(2), exchange(session, &command)).await;
                    let _ = call.reply.send(IpcReply::Wire {
                        reply: Reply::RefusedV1,
                        number: released_number,
                    });
                    return;
                }
            }
            command.clone()
        }
        other => other.clone(),
    };
    let release = if let Command::ReleaseV1 { request } = &outbound {
        RequestId::parse(request)
    } else {
        None
    };
    let exchange = timeout(Duration::from_secs(2), exchange(session, &outbound)).await;
    if let Some(id) = release {
        // Keep forwarding until the host fences dispatch or the deadline.
        registry.forget(&id);
    }
    let Ok(Ok(reply)) = exchange else { return };
    let (request, binding, status) = match &reply {
        Reply::RequestV1 {
            request,
            binding,
            status,
        } => (request, binding, *status),
        Reply::ServingV1 {
            request,
            publication,
            ..
        } if matches!(outbound, Command::QueryV1 { request: ref expected } if request == expected)
            && RequestId::parse(request).is_some_and(|id| registry.is_active(&id)) =>
        {
            let number = RequestId::parse(request).and_then(|id| {
                registry.set_publication(&id, *publication);
                routes.number_of(&id)
            });
            let _ = call.reply.send(IpcReply::Wire { reply, number });
            return;
        }
        Reply::ListeningV1 { request, .. } | Reply::DatagramV1 { request, .. }
            if matches!(outbound, Command::QueryV1 { request: ref expected } if request == expected)
                && RequestId::parse(request).is_some_and(|id| registry.is_active(&id)) =>
        {
            let number = RequestId::parse(request).and_then(|id| routes.number_of(&id));
            let _ = call.reply.send(IpcReply::Wire { reply, number });
            return;
        }
        Reply::BusyV1 | Reply::RefusedV1 => {
            let _ = call.reply.send(IpcReply::Wire {
                reply,
                number: None,
            });
            return;
        }
        _ => return,
    };
    let Some(id) = RequestId::parse(request) else {
        return;
    };
    if let Command::StartV1 { request: expected } = &command {
        if let Some(route) = routes.start(expected, id, binding, Instant::now()) {
            if status == Decision::Approved && !call.reply.is_closed() {
                if let Some(attached) = attach(session, registry, id, route).await {
                    let persistent = route.persistent;
                    route.resume = persistent;
                    let number = routes.assign_number(id);
                    if persistent && routes.save().is_err() {
                        registry.forget(&id);
                        routes.routes.remove(&id);
                        routes.forget_number(&id);
                        let _ = call.reply.send(IpcReply::Wire {
                            reply: Reply::RefusedV1,
                            number: None,
                        });
                    } else if call
                        .reply
                        .send(IpcReply::Wire {
                            reply: attached,
                            number: Some(number),
                        })
                        .is_err()
                    {
                        registry.forget(&id);
                        routes.routes.remove(&id);
                        routes.forget_number(&id);
                        if persistent {
                            let _ = routes.save();
                        }
                    }
                    return;
                }
            } else if route.persistent || status != Decision::Awaiting {
                let number = routes.number_of(&id);
                let _ = call.reply.send(IpcReply::Wire { reply, number });
                return;
            }
        }
        let _ = call.reply.send(IpcReply::Wire {
            reply: Reply::RefusedV1,
            number: None,
        });
        return;
    }
    let mut assigned_number = released_number.or_else(|| routes.number_of(&id));
    if matches!(status, Decision::Approved | Decision::Awaiting)
        && let Some(route) = LocalRoute::new(&command, request, binding, management)
    {
        if route.persistent || status == Decision::Awaiting {
            if routes.routes.len() >= 64 && !routes.routes.contains_key(&id) {
                let _ = call.reply.send(IpcReply::Wire {
                    reply: Reply::BusyV1,
                    number: None,
                });
                return;
            }
            let persistent = route.persistent;
            routes.routes.entry(id).or_insert(route);
            let number = routes.assign_number(id);
            assigned_number = Some(number);
            if persistent && routes.save().is_err() {
                routes.routes.remove(&id);
                routes.forget_number(&id);
                let _ = call.reply.send(IpcReply::Wire {
                    reply: Reply::RefusedV1,
                    number: None,
                });
                return;
            }
        } else if !call.reply.is_closed()
            && let Some(attached) = attach(session, registry, id, &route).await
        {
            let number = routes.assign_number(id);
            if call
                .reply
                .send(IpcReply::Wire {
                    reply: attached,
                    number: Some(number),
                })
                .is_err()
            {
                registry.forget(&id);
                routes.forget_number(&id);
            }
            return;
        }
    }
    let _ = call.reply.send(IpcReply::Wire {
        reply,
        number: assigned_number,
    });
}

#[allow(clippy::too_many_arguments)]
async fn replace_http_call(
    session: &impl ReliableSession,
    registry: &super::relay::Registry,
    management: &str,
    routes: &mut LocalRoutes,
    predecessor: String,
    operation: String,
    local: Port,
    private_ip: Option<std::net::Ipv4Addr>,
    name: String,
    expected_zone: String,
) -> (Reply, Option<u64>) {
    routes.prune(registry);
    let Some(pred_id) = RequestId::parse(&predecessor) else {
        return (Reply::RefusedV1, None);
    };
    if OperationId::parse(&operation).is_none()
        || private_ip.is_some_and(|ip| !ip.is_private())
        || name.contains('.')
    {
        return (Reply::RefusedV1, None);
    }
    let Some(origin) = management.parse::<http::Uri>().ok() else {
        return (Reply::RefusedV1, None);
    };
    let Some(zone) = origin.host().and_then(|h| h.strip_prefix("carrothole.")) else {
        return (Reply::RefusedV1, None);
    };
    if expected_zone != zone {
        return (Reply::RefusedV1, None);
    }
    let Ok(host) = Hostname::parse(&format!("{name}.{expected_zone}")) else {
        return (Reply::RefusedV1, None);
    };
    let hostname = host.as_str().to_owned();
    let expected_binding = format!("https://{hostname}");
    if !registry.is_active(&pred_id)
        || !routes
            .routes
            .get(&pred_id)
            .is_some_and(|route| route.persistent && route.matches_binding(&expected_binding))
    {
        return (Reply::RefusedV1, None);
    }
    let stage = Command::StageReplaceHttpV1 {
        predecessor: predecessor.clone(),
        operation: operation.clone(),
        local,
        private_ip,
        name: name.clone(),
        expected_zone: expected_zone.clone(),
    };
    let stage_reply = timeout(Duration::from_secs(2), exchange(session, &stage)).await;
    let (new_req, new_id) = match stage_reply {
        Ok(Ok(Reply::RequestV1 {
            request,
            binding,
            status: Decision::Approved,
        })) if binding == expected_binding => match RequestId::parse(&request) {
            Some(id) if id != pred_id => (request, id),
            _ => return (Reply::RefusedV1, None),
        },
        Ok(Ok(Reply::BusyV1)) => return (Reply::BusyV1, None),
        _ => return (Reply::RefusedV1, None),
    };
    let Some(http_port) = Port::new(80) else {
        return (Reply::RefusedV1, None);
    };
    // Stage the candidate origin before committing on the host so streams using
    // the new request ID are accepted immediately on swap with zero gap.
    let remembered = if private_ip.is_some() {
        registry.remember_at(new_id, local, http_port, Some(hostname.clone()), private_ip)
    } else {
        registry.remember(new_id, local, http_port, Some(hostname.clone()))
    };
    if !remembered {
        return (Reply::RefusedV1, None);
    }
    let commit = Command::CommitReplaceHttpV1 {
        predecessor,
        request: new_req.clone(),
        operation: operation.clone(),
        hostname: hostname.clone(),
        local,
        private_ip,
    };
    let started = Instant::now();
    let commit_reply = timeout(Duration::from_secs(2), exchange(session, &commit)).await;
    match commit_reply {
        Ok(Ok(Reply::ServingV1 {
            publication,
            request,
            hostname: bound,
            seconds,
        })) if RequestId::parse(&request) == Some(new_id)
            && bound == hostname
            && registry.renew(&new_id, started, seconds) =>
        {
            registry.set_publication(&new_id, publication);
            let source = Command::HttpV1 {
                operation,
                local,
                private_ip,
                name: Some(name),
                expected_zone: Some(expected_zone),
                persistent: true,
            };
            let Some(mut replacement) =
                LocalRoute::new(&source, &new_req, &expected_binding, management)
            else {
                registry.forget(&new_id);
                registry.forget(&pred_id);
                routes.routes.remove(&pred_id);
                routes.forget_number(&pred_id);
                let _ = routes.save();
                return (Reply::RefusedV1, None);
            };
            replacement.resume = true;
            routes.routes.remove(&pred_id);
            routes.forget_number(&pred_id);
            routes.routes.insert(new_id, replacement);
            let number = routes.assign_number(new_id);
            if routes.save().is_err() {
                registry.forget(&new_id);
                registry.forget(&pred_id);
                routes.routes.remove(&new_id);
                routes.forget_number(&new_id);
                return (Reply::RefusedV1, None);
            }
            registry.retire_replaced(&pred_id, &new_id, Duration::from_secs(5));
            (
                Reply::ServingV1 {
                    publication,
                    request,
                    hostname: bound,
                    seconds,
                },
                Some(number),
            )
        }
        Ok(Ok(Reply::BusyV1)) => {
            registry.forget(&new_id);
            (Reply::BusyV1, None)
        }
        _ => {
            registry.forget(&new_id);
            (Reply::RefusedV1, None)
        }
    }
}

pub(crate) async fn relay(
    session: &impl ReliableSession,
    mut rx: tokio::sync::mpsc::Receiver<super::ipc::Call>,
    registry: super::relay::Registry,
    management: &str,
    routes: &mut LocalRoutes,
) {
    for route in routes.routes.values_mut() {
        route.retry_at = Instant::now();
    }
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = tick.tick() => {
                renew_due(session, &registry).await;
                restore(session,&registry,routes).await;
            },
            call = rx.recv() => {
                let Some(call) = call else { return };
                relay_call(session, &registry, management, routes, call).await;
            }
        }
    }
}

/// A declarative route with an optional approved private IPv4 backend. The HTTP name is a single label in the
/// paired host's zone.
#[derive(Clone, Debug)]
pub enum PersistentRoute {
    Http {
        local: Port,
        private_ip: Option<std::net::Ipv4Addr>,
        name: String,
        zone: String,
    },
    Tcp {
        local: Port,
        private_ip: Option<std::net::Ipv4Addr>,
        public: Port,
    },
    Udp {
        local: Port,
        private_ip: Option<std::net::Ipv4Addr>,
        public: Port,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersistentStatus {
    Awaiting,
    Approved,
    Active,
    Released,
    Denied,
    Expired,
    Revoked,
}

fn persistent_status(reply: Reply) -> Result<(RequestId, PersistentStatus), &'static str> {
    let (request, status) = match reply {
        Reply::RequestV1 {
            request, status, ..
        } => (
            request,
            match status {
                Decision::Awaiting => PersistentStatus::Awaiting,
                Decision::Approved => PersistentStatus::Approved,
                Decision::Released => PersistentStatus::Released,
                Decision::Denied => PersistentStatus::Denied,
                Decision::Expired => PersistentStatus::Expired,
                Decision::Revoked => PersistentStatus::Revoked,
            },
        ),
        Reply::ServingV1 { request, .. }
        | Reply::ListeningV1 { request, .. }
        | Reply::DatagramV1 { request, .. } => (request, PersistentStatus::Active),
        Reply::BusyV1 => return Err("host busy; verify request status before retrying"),
        _ => return Err("route request refused"),
    };
    Ok((
        RequestId::parse(&request).ok_or("invalid route response")?,
        status,
    ))
}

async fn ipc_wire(
    config: &crate::config::ConnectorConfig,
    command: Command,
) -> Result<Reply, &'static str> {
    match super::ipc::call(config, IpcCommand::Wire(command)).await? {
        IpcReply::Wire { reply, .. } => Ok(reply),
        IpcReply::UnknownTunnel { .. } => {
            Err("unknown tunnel number; run carrothole list to see active tunnels")
        }
        IpcReply::List { .. } => Err("invalid route response"),
    }
}

/// List all active and tracked local routes on the running connector.
pub async fn list_tunnels(
    config: &crate::config::ConnectorConfig,
) -> Result<Vec<TunnelSummary>, &'static str> {
    match super::ipc::call(config, IpcCommand::List).await? {
        IpcReply::List { tunnels } => Ok(tunnels),
        _ => Err("invalid route response"),
    }
}

/// Prepare a persistent reservation using the caller's stable operation ID.
/// A replay of the same operation returns the original request.
pub async fn prepare_persistent(
    config: &crate::config::ConnectorConfig,
    operation: OperationId,
    route: PersistentRoute,
) -> Result<(RequestId, PersistentStatus), &'static str> {
    let operation = operation.to_string();
    let command = match route {
        PersistentRoute::Http {
            private_ip,
            local,
            name,
            zone,
        } => Command::HttpV1 {
            expected_zone: Some(zone),
            private_ip,
            operation,
            local,
            name: Some(name),
            persistent: true,
        },
        PersistentRoute::Udp {
            private_ip,
            local,
            public,
        } => Command::UdpV1 {
            private_ip,
            operation,
            local,
            public: Some(public),
            persistent: true,
        },
        PersistentRoute::Tcp {
            private_ip,
            local,
            public,
        } => Command::TcpV1 {
            private_ip,
            operation,
            local,
            public: Some(public),
            persistent: true,
        },
    };
    command
        .checked_private_ip()
        .ok_or("invalid private route")?;
    persistent_status(ipc_wire(config, command).await?)
}

pub async fn start_persistent(
    config: &crate::config::ConnectorConfig,
    request: RequestId,
) -> Result<PersistentStatus, &'static str> {
    let command = Command::StartV1 {
        request: request.to_string(),
    };
    let (returned, status) = persistent_status(ipc_wire(config, command).await?)?;
    (returned == request)
        .then_some(status)
        .ok_or("invalid route response")
}

pub async fn stop_persistent(
    config: &crate::config::ConnectorConfig,
    request: RequestId,
) -> Result<PersistentStatus, &'static str> {
    let command = Command::ReleaseV1 {
        request: request.to_string(),
    };
    let (returned, status) = persistent_status(ipc_wire(config, command).await?)?;
    (returned == request)
        .then_some(status)
        .ok_or("invalid route response")
}

/// Atomically replace an active persistent HTTP route keeping the same exact hostname.
/// On refusal or error, the predecessor remains active.
pub async fn replace_persistent_http(
    config: &crate::config::ConnectorConfig,
    predecessor: RequestId,
    operation: OperationId,
    route: PersistentRoute,
) -> Result<(RequestId, PersistentStatus), &'static str> {
    let PersistentRoute::Http {
        local,
        private_ip,
        name,
        zone,
    } = route
    else {
        return Err("atomic replacement supports persistent HTTP routes only");
    };
    let command = Command::ReplaceHttpV1 {
        predecessor: predecessor.to_string(),
        operation: operation.to_string(),
        local,
        private_ip,
        name,
        expected_zone: zone,
    };
    command
        .checked_private_ip()
        .ok_or("invalid private route")?;
    let (returned, status) = persistent_status(ipc_wire(config, command).await?)?;
    if returned == predecessor {
        return Err("invalid route response");
    }
    Ok((returned, status))
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandOutcome {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub number: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binding: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publication: Option<String>,
    pub message: String,
}

fn outcome_from_reply(reply: Reply, number: Option<u64>) -> Result<CommandOutcome, &'static str> {
    match reply {
        Reply::ServingV1 {
            request,
            hostname,
            publication,
            ..
        } if RequestId::parse(&request).is_some() && Hostname::parse(&hostname).is_ok() => {
            let (ok, state, pub_state, message) = match publication {
                None => (
                    true,
                    "serving",
                    Some("ready"),
                    match number {
                        Some(n) => format!("#{n} serving {hostname} ({request})"),
                        None => format!("{request} serving {hostname}"),
                    },
                ),
                Some(Publication::Pending) => (
                    true,
                    "publishing",
                    Some("pending"),
                    match number {
                        Some(n) => {
                            format!(
                                "#{n} publishing {hostname} (DNS and HTTPS pending) ({request})"
                            )
                        }
                        None => format!("{request} publishing {hostname} (DNS and HTTPS pending)"),
                    },
                ),
                Some(Publication::Blocked) => (
                    false,
                    "blocked",
                    Some("blocked"),
                    match number {
                        Some(n) => format!(
                            "#{n} blocked {hostname} (check DNS and Pull Zone ownership) ({request})"
                        ),
                        None => format!(
                            "{request} blocked {hostname} (check DNS and Pull Zone ownership)"
                        ),
                    },
                ),
            };
            Ok(CommandOutcome {
                ok,
                number,
                request_id: Some(request),
                state: state.to_owned(),
                binding: Some(format!("https://{hostname}")),
                hostname: Some(hostname),
                public_port: None,
                protocol: Some("http".to_owned()),
                publication: pub_state.map(str::to_owned),
                message,
            })
        }
        Reply::ListeningV1 {
            request, public, ..
        } if RequestId::parse(&request).is_some() => Ok(CommandOutcome {
            ok: true,
            number,
            request_id: Some(request.clone()),
            state: "listening".to_owned(),
            binding: Some(format!("tcp/{public}")),
            hostname: None,
            public_port: Some(public.get()),
            protocol: Some("tcp".to_owned()),
            publication: None,
            message: match number {
                Some(n) => format!("#{n} listening on host TCP port {public} ({request})"),
                None => format!("{request} listening on host TCP port {public}"),
            },
        }),
        Reply::DatagramV1 {
            request, public, ..
        } if RequestId::parse(&request).is_some() => Ok(CommandOutcome {
            ok: true,
            number,
            request_id: Some(request.clone()),
            state: "listening".to_owned(),
            binding: Some(format!("udp/{public}")),
            hostname: None,
            public_port: Some(public.get()),
            protocol: Some("udp".to_owned()),
            publication: None,
            message: match number {
                Some(n) => format!("#{n} listening on host UDP port {public} ({request})"),
                None => format!("{request} listening on host UDP port {public}"),
            },
        }),
        Reply::RequestV1 {
            request,
            binding,
            status,
        } if RequestId::parse(&request).is_some()
            && binding.len() < 300
            && binding
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-:/".contains(&b)) =>
        {
            let state = format!("{status:?}").to_ascii_lowercase();
            let hostname = binding.strip_prefix("https://").map(str::to_owned);
            let ok = !matches!(
                status,
                Decision::Denied | Decision::Expired | Decision::Revoked
            );
            let message = match number {
                Some(n) => format!("#{n} {binding} {status:?} ({request})"),
                None => format!("{request} {binding} {status:?}"),
            };
            Ok(CommandOutcome {
                ok,
                number,
                request_id: Some(request),
                state,
                binding: Some(binding),
                hostname,
                public_port: None,
                protocol: None,
                publication: None,
                message,
            })
        }
        Reply::BusyV1 => Err("host busy; verify request status before retrying"),
        _ => Err("route request refused"),
    }
}

pub async fn submit_structured(
    config: &crate::config::ConnectorConfig,
    intent: Intent,
) -> Result<CommandOutcome, &'static str> {
    let cmd = IpcCommand::from_intent(intent)?;
    match super::ipc::call(config, cmd).await? {
        IpcReply::Wire { reply, number } => outcome_from_reply(reply, number),
        IpcReply::UnknownTunnel { .. } => {
            Err("unknown tunnel number; run carrothole list to see active tunnels")
        }
        IpcReply::List { .. } => Err("invalid route response"),
    }
}

pub async fn submit_and_wait(
    config: &crate::config::ConnectorConfig,
    intent: Intent,
    max_wait: Duration,
) -> Result<CommandOutcome, &'static str> {
    let deadline = Instant::now() + max_wait;
    let mut outcome = submit_structured(config, intent).await?;
    loop {
        if matches!(outcome.state.as_str(), "serving" | "listening") {
            return Ok(outcome);
        }
        if matches!(
            outcome.state.as_str(),
            "blocked" | "denied" | "expired" | "revoked" | "released"
        ) {
            return Ok(outcome);
        }
        let Some(ref req_id) = outcome.request_id else {
            return Ok(outcome);
        };
        if outcome.state == "approved" {
            outcome = submit_structured(
                config,
                Intent::Start {
                    target: RouteTarget::Request(req_id.clone()),
                },
            )
            .await?;
            continue;
        }
        if Instant::now() >= deadline {
            return Err("timed out waiting for route to become ready");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        outcome = submit_structured(
            config,
            Intent::RouteStatus {
                target: RouteTarget::Request(req_id.clone()),
            },
        )
        .await?;
    }
}

pub async fn submit(
    config: &crate::config::ConnectorConfig,
    intent: Intent,
) -> Result<String, &'static str> {
    submit_structured(config, intent)
        .await
        .map(|outcome| outcome.message)
}

#[cfg(test)]
mod tests {
    #[tokio::test(start_paused = true)]
    async fn busy_renewal_never_extends_a_lease_and_refusal_cancels_it() {
        let registry = super::super::relay::Registry::default();
        let id = RequestId::from_bytes([6; 16]);
        let local = Port::new(3000).unwrap();
        let public = Port::new(31000).unwrap();
        for refusal in [true, false] {
            let now = Instant::now();
            assert!(registry.remember(id, local, public, None));
            assert!(registry.renew(&id, now, 6));
            tokio::time::advance(Duration::from_secs(3)).await;
            finish_renewal(&registry, id, Instant::now(), Some(Reply::BusyV1));
            assert!(registry.is_active(&id));
            assert_eq!(registry.due(Instant::now()), [id]);
            if refusal {
                finish_renewal(&registry, id, Instant::now(), Some(Reply::RefusedV1));
            } else {
                tokio::time::advance(Duration::from_secs(3)).await;
            }
            assert!(!registry.is_active(&id));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn restore_retries_only_inactive_started_routes_before_expiry() {
        let mut routes = LocalRoutes::default();
        let registry = super::super::relay::Registry::default();
        let id = RequestId::from_bytes([7; 16]);
        let cmd = Command::from_intent(
            crate::cli::parse(&["tcp", "3000", "--public-port", "31000", "--persistent"]).unwrap(),
        )
        .unwrap();
        let route = LocalRoute::new(
            &cmd,
            &id.to_string(),
            "tcp/31000",
            "https://carrothole.example.test",
        )
        .unwrap();
        let until = route.until;
        routes.routes.insert(id, route);
        let now = Instant::now();
        assert!(next_restore(&mut routes, &registry, now).is_none());
        routes.routes.get_mut(&id).unwrap().resume = true;
        assert!(next_restore(&mut routes, &registry, now).is_some());
        assert!(next_restore(&mut routes, &registry, now).is_none());
        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(registry.remember(
            id,
            Port::new(3000).unwrap(),
            Port::new(31000).unwrap(),
            None
        ));
        assert!(registry.renew(&id, Instant::now(), 60));
        assert!(next_restore(&mut routes, &registry, Instant::now()).is_none());
        registry.forget(&id);
        assert!(next_restore(&mut routes, &registry, Instant::now()).is_some());
        assert!(next_restore(&mut routes, &registry, until).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn monotonic_numbers_never_reuse_after_release_and_prune() {
        let mut routes = LocalRoutes::default();
        let registry = super::super::relay::Registry::default();
        let id1 = RequestId::from_bytes([11; 16]);
        let id2 = RequestId::from_bytes([12; 16]);
        let id3 = RequestId::from_bytes([13; 16]);
        let cmd = Command::from_intent(
            crate::cli::parse(&["tcp", "3000", "--public-port", "31001"]).unwrap(),
        )
        .unwrap();
        routes.routes.insert(
            id1,
            LocalRoute::new(
                &cmd,
                &id1.to_string(),
                "tcp/31001",
                "https://carrothole.example.test",
            )
            .unwrap(),
        );
        let n1 = routes.assign_number(id1);
        let n2 = routes.assign_number(id2);
        assert_eq!(n1, 1);
        assert_eq!(n2, 2);
        assert_eq!(routes.assign_number(id1), 1);
        assert_eq!(routes.resolve_number(1, &registry), Some(id1));
        assert_eq!(routes.resolve_number(2, &registry), None);
        routes.routes.remove(&id1);
        routes.forget_number(&id1);
        assert_eq!(routes.resolve_number(1, &registry), None);
        let n3 = routes.assign_number(id3);
        assert_eq!(n3, 3);
        assert!(routes.list(&registry).is_empty());
        assert!(registry.remember(
            id3,
            Port::new(8080).unwrap(),
            Port::new(80).unwrap(),
            Some("api.example.test".into())
        ));
        assert!(registry.renew(&id3, Instant::now(), 60));
        let listed = routes.list(&registry);
        assert_eq!(listed.len(), 1);
        // The previous empty list pruned id3 while inactive, so re-adding it gets 4 (never reuses 3).
        assert_eq!(listed[0].number, 4);
        assert_eq!(listed[0].request_id, id3.to_string());
        assert_eq!(listed[0].state, "serving");
        assert_eq!(listed[0].binding, "https://api.example.test");
        assert_eq!(listed[0].local, ":8080");
        assert!(!listed[0].persistent);
        registry.forget(&id3);
        routes.prune(&registry);
        assert_eq!(routes.resolve_number(4, &registry), None);
        assert_eq!(routes.assign_number(id1), 5);
    }

    #[test]
    fn only_a_matching_explicit_start_uses_a_saved_intent() {
        let id = RequestId::from_bytes([1; 16]);
        let other = RequestId::from_bytes([2; 16]).to_string();
        let request = id.to_string();
        let command = Command::from_intent(
            crate::cli::parse(&["http", "8080", "--name", "api", "--persistent"]).unwrap(),
        )
        .unwrap();
        let binding = "https://api.example.test";
        let management = "https://carrothole.example.test";
        let now = Instant::now();
        assert!(
            LocalRoute::new(&command, &request, "https://api.other.test", management).is_none()
        );
        assert!(
            LocalRoute::new(&command, &request, "https://other.example.test", management).is_none()
        );
        let route = LocalRoute::new(&command, &request, binding, management).unwrap();
        let until = route.until;
        let mut routes = LocalRoutes::default();
        assert!(routes.start(&request, id, binding, now).is_none());
        routes.routes.insert(id, route);
        assert!(routes.start(&other, id, binding, now).is_none());
        assert!(
            routes
                .start(&request, id, "https://other.example.test", now)
                .is_none()
        );
        assert!(routes.start(&request, id, binding, until).is_none());
        let saved = routes.start(&request, id, binding, now).unwrap();
        assert!(saved.persistent);
        assert!(!saved.resume);
        assert!(matches!(saved.attach, Command::AttachHttpV1 { local, .. } if local.get() == 8080));
    }

    use super::*;
    #[tokio::test(start_paused = true)]
    async fn only_explicitly_busy_status_reads_are_retried() {
        let request = RequestId::from_bytes([4; 16]).to_string();
        let query = Command::QueryV1 {
            request: request.clone(),
        };
        let mut count = 0;
        let reply = with_read_retry(&query, || {
            count += 1;
            std::future::ready(Ok(if count == 1 {
                Reply::BusyV1
            } else {
                Reply::RefusedV1
            }))
        })
        .await
        .unwrap();
        assert_eq!(count, 2);
        assert!(matches!(reply, Reply::RefusedV1));
        for (command, expected) in [
            (query.clone(), 3),
            (
                Command::ReleaseV1 {
                    request: request.clone(),
                },
                1,
            ),
            (Command::StartV1 { request }, 1),
            (
                Command::from_intent(
                    crate::cli::parse(&["http", "8080", "--name", "api"]).unwrap(),
                )
                .unwrap(),
                1,
            ),
        ] {
            let mut attempts = 0;
            let response = with_read_retry(&command, || {
                attempts += 1;
                std::future::ready(Ok(Reply::BusyV1))
            })
            .await
            .unwrap();
            assert!(matches!(response, Reply::BusyV1));
            assert_eq!(attempts, expected);
        }
        let mut attempts = 0;
        assert!(
            with_read_retry(&query, || {
                attempts += 1;
                std::future::ready(Err(io::ErrorKind::BrokenPipe.into()))
            })
            .await
            .is_err()
        );
        assert_eq!(attempts, 1);
    }
    #[test]
    fn delegated_names_are_exact_and_limited_to_one_child() {
        let management = "https://carrothole.example.test";
        let id = RequestId::from_bytes([4; 16]).to_string();
        let mut cmd =
            Command::from_intent(crate::cli::parse(&["http", "3000", "--name", "api"]).unwrap())
                .unwrap();
        let good = "https://api.apps.example.test";
        assert!(LocalRoute::new(&cmd, &id, good, management).is_some());
        for bad in [
            "https://api.apps.foreign.test",
            "https://api.a.apps.example.test",
            "https://other.apps.example.test",
        ] {
            assert!(LocalRoute::new(&cmd, &id, bad, management).is_none());
        }
        if let Command::HttpV1 { expected_zone, .. } = &mut cmd {
            *expected_zone = Some("example.test".into());
        }
        assert!(LocalRoute::new(&cmd, &id, good, management).is_none());
    }
    #[test]
    fn controller_zone_must_match_the_actual_host() {
        let request = || Command::HttpV1 {
            private_ip: None,
            operation: OperationId::from_bytes([1; 16]).to_string(),
            local: Port::new(80).unwrap(),
            name: Some("api".into()),
            persistent: true,
            expected_zone: Some("example.test".into()),
        };
        assert!(request().spec("other.test").is_none());
        assert!(request().spec("example.test").is_some());
    }
    #[test]
    fn private_commands_require_exact_persistent_rfc1918_routes() {
        let request = |addr: &str, persistent, public| Command::TcpV1 {
            private_ip: Some(addr.parse().unwrap()),
            persistent,
            public,
            local: Port::new(3000).unwrap(),
            operation: OperationId::from_bytes([1; 16]).to_string(),
        };
        let public = Port::new(30100);
        for address in [
            "127.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "203.0.113.1",
            "224.0.0.1",
        ] {
            assert!(
                request(address, true, public)
                    .spec("example.test")
                    .is_none()
            );
        }
        assert!(
            request("10.0.0.1", false, public)
                .spec("example.test")
                .is_none()
        );
        assert!(
            request("10.0.0.1", true, None)
                .spec("example.test")
                .is_none()
        );
        let command = request("10.0.0.1", true, public);
        let (_, spec) = command.clone().spec("example.test").unwrap();
        assert!(spec.private_network);
        assert_eq!(
            spec.destination,
            Destination::Tcp("10.0.0.1:3000".parse().unwrap())
        );
        let route = LocalRoute::new(
            &command,
            "id",
            "tcp/30100",
            "https://carrothole.example.test",
        )
        .unwrap();
        assert!(
            matches!(route.attach,Command::AttachTcpV1{private_ip:Some(ip),..} if ip.octets()==[10,0,0,1])
        );
    }
    #[test]
    fn scoped_requests_never_take_an_origin_or_identity() {
        let cmd = Command::from_intent(
            crate::cli::parse(&["tcp", "22", "--public-port", "3100"]).unwrap(),
        )
        .unwrap();
        let (_, spec) = cmd.spec("example.test").unwrap();
        assert_eq!(
            spec.destination,
            Destination::Tcp("127.0.0.1:22".parse().unwrap())
        );
        assert_eq!(spec.public, PublicRequest::Tcp(Port::new(3100)));
        assert!(!spec.private_network);
        for field in ["device", "enrollment", "destination", "local"] {
            let body = format!(
                r#"{{"command":"TcpV1","operation":"x","local":22,"persistent":false,"{field}":23}}"#
            );
            assert!(serde_json::from_str::<Command>(&body).is_err());
        }
        let op = OperationId::from_bytes([1; 16]).to_string();
        let nested = Command::HttpV1 {
            private_ip: None,
            operation: op,
            local: Port::new(80).unwrap(),
            name: Some("other.zone".into()),
            expected_zone: None,
            persistent: false,
        };
        assert!(nested.spec("example.test").is_none());
    }
    #[tokio::test]
    async fn enforces_stream_limit_before_decode() {
        let mut oversized = br#"{"command":"ReleaseV1","request":"x"}"#.to_vec();
        oversized.resize(4097, b' ');
        assert!(read::<_, Command>(&mut oversized.as_slice()).await.is_err());
    }
}
