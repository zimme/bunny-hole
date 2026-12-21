//! Docker Compose discovery and Carrothole route-label adapter.
use super::{
    Adapter, Binding, ControllerCommand, Error, Reconciler, RouteDeclaration, RouteKey, Snapshot,
    run_json_command,
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    num::NonZeroU16,
};

const PREFIX: &str = "dev.carrothole.routes.";

/// Reads the rendered Compose model using the Docker Compose CLI. No shell is used;
/// project scope is checked against the exact normalized project name in the output.
pub fn discover(project: &str, zone: &str, revision: u64) -> Snapshot<ControllerCommand> {
    match run_json_command(
        "docker",
        &[
            "compose",
            "--project-name",
            project,
            "config",
            "--format",
            "json",
        ],
    ) {
        Ok(value) => parse_config(&value, project, zone, revision),
        Err(error) => Snapshot::Unavailable(error),
    }
}

pub fn parse_config(
    value: &Value,
    expected_project: &str,
    zone: &str,
    revision: u64,
) -> Snapshot<ControllerCommand> {
    if expected_project.is_empty() || !valid_zone(zone) || revision == 0 {
        return Snapshot::Unavailable("invalid Compose controller configuration".into());
    }
    let Some(project) = value.get("name").and_then(Value::as_str) else {
        return Snapshot::Unavailable("Compose project name missing".into());
    };
    if project != expected_project {
        return Snapshot::Unavailable("Compose project scope mismatch".into());
    }
    let Some(services) = value.get("services").and_then(Value::as_object) else {
        return Snapshot::Unavailable("Compose services missing".into());
    };
    let mut routes = Vec::new();
    let mut errors = Vec::new();
    for (service_name, service) in services {
        if !service.is_object() {
            errors.push(format!(
                "service {service_name}: configuration is malformed"
            ));
            continue;
        }
        let Some(labels) = service.get("labels") else {
            continue;
        };
        let parsed = match parse_labels(labels) {
            Ok(labels) => labels,
            Err(_) => {
                errors.push(format!("service {service_name}: labels are malformed"));
                continue;
            }
        };
        let route_labels: Vec<_> = parsed
            .iter()
            .filter(|(k, _)| k.starts_with(PREFIX))
            .collect();
        if route_labels.is_empty() {
            continue;
        }
        let valid_scale = service
            .get("scale")
            .is_none_or(|value| value.as_u64() == Some(1));
        let valid_deploy = service.get("deploy").is_none_or(|value| {
            value.is_object()
                && value
                    .get("replicas")
                    .is_none_or(|replicas| replicas.as_u64() == Some(1))
                && value
                    .get("mode")
                    .is_none_or(|mode| mode.as_str() == Some("replicated"))
        });
        if !valid_scale || !valid_deploy {
            errors.push(format!(
                "service {service_name}: route services must have one replica"
            ));
            continue;
        }
        let mut grouped = BTreeMap::<String, BTreeMap<String, String>>::new();
        let mut duplicate = false;
        for (key, value) in route_labels {
            let rest = &key[PREFIX.len()..];
            let Some((route_name, field)) = rest.split_once('.') else {
                duplicate = true;
                break;
            };
            if route_name.is_empty()
                || field.is_empty()
                || route_name.contains('.')
                || !route_name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                duplicate = true;
                break;
            }
            if grouped
                .entry(route_name.to_owned())
                .or_default()
                .insert(field.to_owned(), value.clone())
                .is_some()
            {
                duplicate = true;
                break;
            }
        }
        if duplicate {
            errors.push(format!(
                "service {service_name}: duplicate or malformed route labels"
            ));
            continue;
        }
        for (route_name, fields) in grouped {
            match build_route(&fields, zone, service_name) {
                Ok(route) => {
                    let uid = format!("{project}/{service_name}");
                    let key = RouteKey {
                        adapter: Adapter::Compose,
                        scope_id: project.into(),
                        resource_uid: uid,
                        route_name,
                    };
                    routes.push(ControllerCommand::new(key, revision, route));
                }
                Err(_) => errors.push(format!(
                    "service {service_name}: route declaration rejected"
                )),
            }
        }
    }
    if errors.is_empty() {
        Snapshot::Complete(routes)
    } else {
        Snapshot::Partial {
            items: routes,
            errors,
        }
    }
}

/// Assign monotonic Compose revisions from the durable applied journal. Compose does
/// not expose object generations; content hashes are intentionally not treated as an
/// ordering. A changed declaration advances its previous revision by one.
pub fn assign_revisions(
    snapshot: Snapshot<ControllerCommand>,
    previous: &Reconciler,
) -> Snapshot<ControllerCommand> {
    let update = |mut commands: Vec<ControllerCommand>| {
        for command in &mut commands {
            command.revision = previous
                .applied
                .get(&command.key)
                .filter(|old| old.route == command.route)
                .map_or_else(
                    || previous.compose_revision.saturating_add(1),
                    |old| old.revision,
                );
            command.operation_id =
                super::operation_id(&command.key, command.revision, &command.route);
        }
        commands
    };
    match snapshot {
        Snapshot::Complete(items) => Snapshot::Complete(update(items)),
        Snapshot::Partial { items, errors } => Snapshot::Partial {
            items: update(items),
            errors,
        },
        Snapshot::Restricted { .. } => Snapshot::Unavailable("invalid Compose snapshot".into()),
        Snapshot::Unavailable(error) => Snapshot::Unavailable(error),
    }
}

fn parse_labels(value: &Value) -> Result<BTreeMap<String, String>, ()> {
    let mut labels = BTreeMap::new();
    match value {
        Value::Object(object) => {
            for (key, value) in object {
                let Some(value) = value.as_str() else {
                    return Err(());
                };
                labels.insert(key.clone(), value.to_owned());
            }
        }
        Value::Array(values) => {
            for value in values {
                let Some(pair) = value.as_str() else {
                    return Err(());
                };
                let Some((key, value)) = pair.split_once('=') else {
                    return Err(());
                };
                if labels.insert(key.to_owned(), value.to_owned()).is_some() {
                    return Err(());
                }
            }
        }
        _ => return Err(()),
    }
    Ok(labels)
}

fn build_route(
    fields: &BTreeMap<String, String>,
    zone: &str,
    _service: &str,
) -> Result<RouteDeclaration, Error> {
    let allowed = [
        "protocol",
        "name",
        "public-port",
        "target-port",
        "target-address",
        "allow-private-network",
    ];
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(Error::InvalidRoute);
    }
    let protocol = fields.get("protocol").ok_or(Error::InvalidRoute)?;
    let local = parse_port(fields.get("target-port").ok_or(Error::InvalidRoute)?)?;
    let private_network = match fields
        .get("allow-private-network")
        .map(String::as_str)
        .unwrap_or("false")
    {
        "true" => true,
        "false" => false,
        _ => return Err(Error::InvalidRoute),
    };
    let binding = match protocol.as_str() {
        "http" => {
            let name = fields.get("name").ok_or(Error::InvalidRoute)?;
            if name.contains('.') || !valid_label(name) {
                return Err(Error::InvalidRoute);
            }
            Binding::Http {
                hostname: format!("{name}.{zone}"),
            }
        }
        "tcp" => Binding::Tcp {
            public_port: fields
                .get("public-port")
                .map(|v| parse_port(v))
                .transpose()?
                .map(NonZeroU16::get),
        },
        "udp" => Binding::Udp {
            public_port: Some(
                parse_port(fields.get("public-port").ok_or(Error::InvalidRoute)?)?.get(),
            ),
        },
        _ => return Err(Error::InvalidRoute),
    };
    if protocol == "http" && fields.contains_key("public-port") {
        return Err(Error::InvalidRoute);
    }
    let destination = if let Some(address) = fields.get("target-address") {
        let address: SocketAddr = address
            .parse::<std::net::Ipv4Addr>()
            .map(|ip| SocketAddr::from((ip, local.get())))
            .or_else(|_| address.parse())
            .map_err(|_| Error::InvalidRoute)?;
        if address.port() != local.get() {
            return Err(Error::InvalidRoute);
        }
        address
    } else {
        SocketAddr::from(([127, 0, 0, 1], local.get()))
    };
    if private_network && destination.ip().is_loopback() {
        return Err(Error::PrivateNetworkConsentRequired);
    }
    if !private_network && !destination.ip().is_loopback() {
        return Err(Error::PrivateNetworkConsentRequired);
    }
    if let IpAddr::V4(ip) = destination.ip()
        && (ip.is_link_local() || ip.is_broadcast() || ip.is_multicast())
    {
        return Err(Error::InvalidRoute);
    }
    if let IpAddr::V6(ip) = destination.ip()
        && !ip.is_unique_local()
        && !ip.is_unicast_link_local()
        && !ip.is_loopback()
    {
        return Err(Error::InvalidRoute);
    }
    Ok(RouteDeclaration {
        binding,
        destination,
        private_network,
        persistent: true,
    })
}

fn parse_port(text: &str) -> Result<NonZeroU16, Error> {
    let port = text.parse::<u16>().map_err(|_| Error::InvalidRoute)?;
    NonZeroU16::new(port).ok_or(Error::InvalidRoute)
}
fn valid_label(text: &str) -> bool {
    (1..=63).contains(&text.len())
        && !text.starts_with('-')
        && !text.ends_with('-')
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
fn valid_zone(text: &str) -> bool {
    text.split('.').count() >= 2 && text.split('.').all(valid_label)
}
