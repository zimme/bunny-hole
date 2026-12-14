//! One bounded request and one reply per connector-initiated stream.
//! Enrollment and device are deliberately absent. Only the admitted session supplies them.
use crate::{
    cli::{Intent, Protocol},
    identity::OsEntropy,
    policy::*,
    stream::ReliableSession,
};
use serde::{Deserialize, Serialize};
use std::{io, num::NonZeroU16 as Port, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
    },
    AttachTcpV1 {
        request: String,
        public: Port,
        local: Port,
    },
    HttpV1 {
        operation: String,
        local: Port,
        name: Option<String>,
        persistent: bool,
    },
    TcpV1 {
        operation: String,
        local: Port,
        public: Option<Port>,
        persistent: bool,
    },
    UdpV1 {
        operation: String,
        local: Port,
        public: Option<Port>,
        persistent: bool,
    },
    ReleaseV1 {
        request: String,
    },
    QueryV1 {
        request: String,
    },
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(tag = "reply", deny_unknown_fields)]
pub(crate) enum Reply {
    ServingV1 {
        request: String,
        hostname: String,
    },
    ListeningV1 {
        request: String,
        public: Port,
    },
    RequestV1 {
        request: String,
        binding: String,
        status: Decision,
    },
    RefusedV1,
    BusyV1,
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub(crate) enum Decision {
    Awaiting,
    Approved,
    Released,
    Denied,
    Expired,
    Revoked,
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
                        local,
                        name,
                        persistent,
                    },
                    Protocol::Tcp => Self::TcpV1 {
                        operation,
                        local,
                        public: public_port,
                        persistent,
                    },
                    Protocol::Udp => Self::UdpV1 {
                        operation,
                        local,
                        public: public_port,
                        persistent,
                    },
                })
            }
            Intent::Start { request } if RequestId::parse(&request).is_some() => {
                Ok(Self::StartV1 { request })
            }
            Intent::RouteStatus { request } if RequestId::parse(&request).is_some() => {
                Ok(Self::QueryV1 { request })
            }
            Intent::Stop { lease_id } if RequestId::parse(&lease_id).is_some() => {
                Ok(Self::ReleaseV1 { request: lease_id })
            }
            _ => Err("expected a route command or request ID"),
        }
    }

    pub(crate) fn spec(self, zone: &str) -> Option<(OperationId, RouteSpec)> {
        let (operation, public, destination, persistent) = match self {
            Self::HttpV1 {
                operation,
                local,
                name,
                persistent,
            } => {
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
                    Destination::local_http(local),
                    persistent,
                )
            }
            Self::TcpV1 {
                operation,
                local,
                public,
                persistent,
            } => (
                operation,
                PublicRequest::Tcp(public),
                Destination::Tcp(([127, 0, 0, 1], local.get()).into()),
                persistent,
            ),
            Self::UdpV1 {
                operation,
                local,
                public,
                persistent,
            } => (
                operation,
                PublicRequest::Udp(public),
                Destination::Udp(([127, 0, 0, 1], local.get()).into()),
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
                private_network: false,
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
    let mut stream = session
        .open()
        .await
        .map_err(|_| io::ErrorKind::NotConnected)?;
    write(&mut stream, cmd).await?;
    read(&mut stream).await
}

// Local-only, session-scoped intentions. A host reply cannot create a target.
#[derive(Default)]
struct Pending(std::collections::HashMap<String, (Command, String, std::time::Instant)>);
impl Pending {
    fn observe(
        &mut self,
        command: &Command,
        reply: &Reply,
        now: std::time::Instant,
    ) -> Option<Command> {
        self.0.retain(|_, (_, _, until)| now < *until);
        let Reply::RequestV1 {
            request,
            binding,
            status,
        } = reply
        else {
            return None;
        };
        if let Command::StartV1 { request: expected } = command {
            if request != expected {
                return None;
            }
            let (_, original, _) = self.0.get(request)?;
            if original != binding {
                return None;
            }
            if *status == Decision::Awaiting {
                return None;
            }
            let (intent, _, _) = self.0.remove(request)?;
            return (*status == Decision::Approved).then_some(intent);
        }
        if *status == Decision::Awaiting
            && self.0.len() < 64
            && RequestId::parse(request).is_some()
            && matches!(
                command,
                Command::HttpV1 {
                    name: Some(_),
                    persistent: false,
                    ..
                } | Command::TcpV1 {
                    public: Some(_),
                    persistent: false,
                    ..
                }
            )
        {
            self.0.entry(request.clone()).or_insert_with(|| {
                (
                    command.clone(),
                    binding.clone(),
                    now + Duration::from_secs(300),
                )
            });
        }
        None
    }
}

pub(crate) async fn relay(
    session: &impl ReliableSession,
    mut rx: tokio::sync::mpsc::Receiver<super::ipc::Call>,
    registry: super::relay::Registry,
    management: &str,
) {
    let mut pending = Pending::default();
    while let Some(call) = rx.recv().await {
        if call.reply.is_closed()
            || matches!(
                call.command,
                Command::AttachHttpV1 { .. } | Command::AttachTcpV1 { .. }
            )
        {
            continue;
        }
        if let Command::ReleaseV1 { request } = &call.command
            && let Some(id) = RequestId::parse(request)
        {
            pending.0.remove(request);
            registry.forget(&id);
        }
        let outbound = match &call.command {
            Command::StartV1 { request } => Command::QueryV1 {
                request: request.clone(),
            },
            other => other.clone(),
        };
        let Ok(Ok(reply)) =
            tokio::time::timeout(Duration::from_secs(3), exchange(session, &outbound)).await
        else {
            continue;
        };
        if matches!(reply, Reply::ServingV1 { .. } | Reply::ListeningV1 { .. }) {
            continue;
        }
        let resumed = pending.observe(&call.command, &reply, std::time::Instant::now());
        if matches!(call.command, Command::StartV1 { .. }) && resumed.is_none() {
            let _ = call.reply.send(Reply::RefusedV1);
            continue;
        }
        let intent = resumed.as_ref().unwrap_or(&call.command);
        if let (
            Command::HttpV1 {
                name: Some(label),
                local,
                persistent: false,
                ..
            },
            Reply::RequestV1 {
                request,
                binding,
                status: Decision::Approved,
            },
        ) = (intent, &reply)
            && let Some(zone) = management.strip_prefix("https://bunny-hole.")
            && let hostname = format!("{label}.{zone}")
            && Hostname::parse(&hostname).is_ok()
            && !label.contains('.')
            && binding == &format!("https://{hostname}")
            && let Some(id) = RequestId::parse(request)
            && !call.reply.is_closed()
            && registry.remember(id, *local, Port::new(80).unwrap(), Some(hostname.clone()))
        {
            let attach = Command::AttachHttpV1 {
                request: request.clone(),
                hostname: hostname.clone(),
                local: *local,
            };
            if let Ok(Ok(Reply::ServingV1 {
                request: ack,
                hostname: bound,
            })) = tokio::time::timeout(Duration::from_secs(1), exchange(session, &attach)).await
                && ack == *request
                && bound == hostname
            {
                if call
                    .reply
                    .send(Reply::ServingV1 {
                        request: ack,
                        hostname: bound,
                    })
                    .is_err()
                {
                    registry.forget(&id);
                }
                continue;
            }
            registry.forget(&id);
        }
        if let (
            Command::TcpV1 {
                local,
                public: Some(public),
                persistent: false,
                ..
            },
            Reply::RequestV1 {
                request,
                binding,
                status: Decision::Approved,
            },
        ) = (intent, &reply)
            && binding == &format!("tcp/{public}")
            && let Some(id) = RequestId::parse(request)
            && !call.reply.is_closed()
            && registry.remember(id, *local, *public, None)
        {
            let attach = Command::AttachTcpV1 {
                request: request.clone(),
                public: *public,
                local: *local,
            };
            if let Ok(Ok(Reply::ListeningV1 {
                request: ack,
                public: bound,
            })) = tokio::time::timeout(Duration::from_secs(1), exchange(session, &attach)).await
                && ack == *request
                && bound == *public
            {
                if call
                    .reply
                    .send(Reply::ListeningV1 {
                        request: ack,
                        public: bound,
                    })
                    .is_err()
                {
                    registry.forget(&id);
                }
                continue;
            }
            registry.forget(&id);
        }
        let _ = call.reply.send(reply);
    }
}

pub async fn submit(
    config: &crate::config::ConnectorConfig,
    intent: Intent,
) -> Result<String, &'static str> {
    let cmd = Command::from_intent(intent)?;
    match super::ipc::call(config, cmd).await? {
        Reply::ServingV1 { request, hostname }
            if RequestId::parse(&request).is_some() && Hostname::parse(&hostname).is_ok() =>
        {
            Ok(format!(
                "{request} serving {hostname} on host loopback for up to 60 seconds"
            ))
        }
        Reply::ListeningV1 { request, public } if RequestId::parse(&request).is_some() => Ok(
            format!("{request} listening on host loopback 127.0.0.1:{public} for up to 60 seconds"),
        ),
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
            Ok(format!("{request} {binding} {status:?}"))
        }
        Reply::BusyV1 => Err("host busy; verify request status before retrying"),
        _ => Err("route request refused"),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_a_matching_explicit_start_consumes_a_pending_intent() {
        let mut pending = Pending::default();
        let now = std::time::Instant::now();
        let request = RequestId::from_bytes([1; 16]).to_string();
        let publish =
            Command::from_intent(crate::cli::parse(&["http", "8080", "--name", "api"]).unwrap())
                .unwrap();
        let reply = |status, binding: &str| Reply::RequestV1 {
            request: request.clone(),
            binding: binding.into(),
            status,
        };
        let name = "https://api.example.test";
        let start = Command::StartV1 {
            request: request.clone(),
        };
        let approved = reply(Decision::Approved, name);
        assert!(pending.observe(&start, &approved, now).is_none());
        let waiting = reply(Decision::Awaiting, name);
        pending.observe(&publish, &waiting, now);
        assert!(
            pending
                .observe(
                    &Command::QueryV1 {
                        request: request.clone()
                    },
                    &approved,
                    now
                )
                .is_none()
        );
        assert!(
            pending
                .observe(
                    &Command::StartV1 {
                        request: RequestId::from_bytes([2; 16]).to_string()
                    },
                    &approved,
                    now
                )
                .is_none()
        );
        assert!(
            pending
                .observe(
                    &start,
                    &reply(Decision::Approved, "https://other.example.test"),
                    now
                )
                .is_none()
        );
        assert!(
            matches!(pending.observe(&start,&approved,now),Some(Command::HttpV1{local,..}) if local.get()==8080)
        );
        assert!(pending.observe(&start, &approved, now).is_none());
        pending.observe(&publish, &waiting, now);
        assert!(
            pending
                .observe(&start, &approved, now + Duration::from_secs(300))
                .is_none()
        );
        pending.observe(&publish, &waiting, now);
        assert!(
            pending
                .observe(&start, &reply(Decision::Denied, name), now)
                .is_none()
        );
        assert!(pending.observe(&start, &approved, now).is_none());
    }
    use super::*;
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
            operation: op,
            local: Port::new(80).unwrap(),
            name: Some("other.zone".into()),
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
