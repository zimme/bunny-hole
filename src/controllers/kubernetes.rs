//! Least-privilege Gateway API JSON discovery adapter.
//!
//! The adapter accepts only one parent, one listener, one rule and one Service
//! backend. It never interprets missing/failed lists as an empty desired state.
use super::{
    Adapter, Binding, ControllerCommand, Error, RouteDeclaration, RouteKey, Snapshot,
    run_json_command,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
};

const HTTP_ROUTE: &str = "HTTPRoute";
const TCP_ROUTE: &str = "TCPRoute";
const UDP_ROUTE: &str = "UDPRoute";

/// Each kind is listed independently so a failed list is distinguishable from a
/// successful empty list. Namespace scope is explicit (`-A` plus local filtering).
pub fn discover(
    scope: &str,
    gateway_class: &str,
    allowed_namespaces: &BTreeSet<String>,
) -> Snapshot<ControllerCommand> {
    let queries: [(&str, &[&str]); 7] = [
        (
            "gateways",
            &[
                "get",
                "gateways.gateway.networking.k8s.io",
                "-A",
                "-o",
                "json",
            ],
        ),
        (
            "httproutes",
            &[
                "get",
                "httproutes.gateway.networking.k8s.io",
                "-A",
                "-o",
                "json",
            ],
        ),
        (
            "tcproutes",
            &[
                "get",
                "tcproutes.gateway.networking.k8s.io",
                "-A",
                "-o",
                "json",
            ],
        ),
        (
            "udproutes",
            &[
                "get",
                "udproutes.gateway.networking.k8s.io",
                "-A",
                "-o",
                "json",
            ],
        ),
        ("services", &["get", "services", "-A", "-o", "json"]),
        ("namespaces", &["get", "namespaces", "-o", "json"]),
        (
            "referencegrants",
            &[
                "get",
                "referencegrants.gateway.networking.k8s.io",
                "-A",
                "-o",
                "json",
            ],
        ),
    ];
    let mut docs = BTreeMap::new();
    let mut errors = Vec::new();
    for (name, args) in queries {
        match run_json_command("kubectl", args) {
            Ok(value) => {
                docs.insert(name, value);
            }
            Err(_) => errors.push(format!("{name} list unavailable")),
        }
    }
    let result = parse_documents(
        scope,
        gateway_class,
        allowed_namespaces,
        &docs,
        errors.clone(),
    );
    if errors.is_empty() {
        result
    } else {
        match result {
            Snapshot::Complete(items) | Snapshot::Partial { items, .. } => {
                Snapshot::Partial { items, errors }
            }
            Snapshot::Unavailable(message) => Snapshot::Unavailable(message),
        }
    }
}

pub fn parse_documents(
    scope: &str,
    gateway_class: &str,
    allowed_namespaces: &BTreeSet<String>,
    docs: &BTreeMap<&str, Value>,
    mut errors: Vec<String>,
) -> Snapshot<ControllerCommand> {
    if scope.is_empty() || gateway_class.is_empty() || allowed_namespaces.is_empty() {
        return Snapshot::Unavailable("invalid Kubernetes controller configuration".into());
    }
    let required = [
        "gateways",
        "httproutes",
        "tcproutes",
        "udproutes",
        "services",
        "namespaces",
        "referencegrants",
    ];
    let mut lists = BTreeMap::<&str, Vec<Value>>::new();
    for kind in required {
        match docs
            .get(kind)
            .and_then(|v| v.get("items"))
            .and_then(Value::as_array)
        {
            Some(items) => {
                lists.insert(kind, items.clone());
            }
            None => errors.push(format!("{kind} list malformed")),
        }
    }
    let namespaces: BTreeMap<String, Value> = lists
        .get("namespaces")
        .into_iter()
        .flatten()
        .filter_map(|ns| {
            let name = ns.pointer("/metadata/name")?.as_str()?;
            Some((name.to_owned(), ns.clone()))
        })
        .collect();
    let services: BTreeMap<(String, String), Value> = lists
        .get("services")
        .into_iter()
        .flatten()
        .filter_map(|svc| {
            let namespace = svc.pointer("/metadata/namespace")?.as_str()?;
            let name = svc.pointer("/metadata/name")?.as_str()?;
            Some(((namespace.to_owned(), name.to_owned()), svc.clone()))
        })
        .collect();
    let grants = lists.get("referencegrants").cloned().unwrap_or_default();
    let gateways: BTreeMap<(String, String), Value> = lists
        .get("gateways")
        .into_iter()
        .flatten()
        .filter_map(|gw| {
            let ns = gw.pointer("/metadata/namespace")?.as_str()?;
            let name = gw.pointer("/metadata/name")?.as_str()?;
            Some(((ns.to_owned(), name.to_owned()), gw.clone()))
        })
        .collect();

    let catalog = Catalog {
        gateways: &gateways,
        services: &services,
        namespaces: &namespaces,
        grants: &grants,
    };

    let mut commands = Vec::new();
    for kind in [HTTP_ROUTE, TCP_ROUTE, UDP_ROUTE] {
        let list_key = match kind {
            HTTP_ROUTE => "httproutes",
            TCP_ROUTE => "tcproutes",
            _ => "udproutes",
        };
        for route in lists.get(list_key).into_iter().flatten() {
            match route_command(
                scope,
                gateway_class,
                allowed_namespaces,
                kind,
                route,
                &catalog,
            ) {
                Ok(Some(command)) => commands.push(command),
                Ok(None) => {}
                Err(_) => errors.push(format!("{kind} rejected by Gateway API subset")),
            }
        }
    }
    if errors.is_empty() {
        Snapshot::Complete(commands)
    } else {
        Snapshot::Partial {
            items: commands,
            errors,
        }
    }
}

struct Catalog<'a> {
    gateways: &'a BTreeMap<(String, String), Value>,
    services: &'a BTreeMap<(String, String), Value>,
    namespaces: &'a BTreeMap<String, Value>,
    grants: &'a [Value],
}

fn route_command(
    scope: &str,
    expected_class: &str,
    allowed_namespaces: &BTreeSet<String>,
    kind: &str,
    route: &Value,
    catalog: &Catalog<'_>,
) -> Result<Option<ControllerCommand>, Error> {
    let Catalog {
        gateways,
        services,
        namespaces,
        grants,
    } = catalog;
    let metadata = route.get("metadata").ok_or(Error::InvalidIdentity)?;
    let route_ns = metadata
        .get("namespace")
        .and_then(Value::as_str)
        .ok_or(Error::InvalidIdentity)?;
    if !allowed_namespaces.contains(route_ns) {
        return Ok(None);
    }
    let uid = metadata
        .get("uid")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .ok_or(Error::InvalidIdentity)?;
    let generation = metadata
        .get("generation")
        .and_then(Value::as_u64)
        .filter(|v| *v > 0)
        .ok_or(Error::InvalidIdentity)?;
    let spec = route.get("spec").ok_or(Error::InvalidRoute)?;
    let refs = spec
        .get("parentRefs")
        .and_then(Value::as_array)
        .ok_or(Error::InvalidRoute)?;
    if refs.len() != 1 {
        return Err(Error::InvalidRoute);
    }
    let parent = &refs[0];
    if parent
        .get("group")
        .and_then(Value::as_str)
        .is_some_and(|group| group != "gateway.networking.k8s.io")
        || parent
            .get("kind")
            .and_then(Value::as_str)
            .is_some_and(|kind| kind != "Gateway")
    {
        return Err(Error::InvalidRoute);
    }
    let gw_name = parent
        .get("name")
        .and_then(Value::as_str)
        .ok_or(Error::InvalidRoute)?;
    let gw_ns = parent
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or(route_ns);
    let section = parent
        .get("sectionName")
        .and_then(Value::as_str)
        .ok_or(Error::InvalidRoute)?;
    let Some(gateway) = gateways.get(&(gw_ns.to_owned(), gw_name.to_owned())) else {
        return Ok(None);
    };
    if gateway
        .pointer("/spec/gatewayClassName")
        .and_then(Value::as_str)
        != Some(expected_class)
    {
        return Ok(None);
    }
    if gw_ns != route_ns
        && !reference_allowed(grants, gw_ns, route_ns, kind, "Gateway", Some(gw_name))
    {
        return Err(Error::InvalidRoute);
    }
    let gw_uid = gateway
        .pointer("/metadata/uid")
        .and_then(Value::as_str)
        .ok_or(Error::InvalidIdentity)?;
    let listeners = gateway
        .pointer("/spec/listeners")
        .and_then(Value::as_array)
        .ok_or(Error::InvalidRoute)?;
    let listener = listeners
        .iter()
        .find(|l| l.get("name").and_then(Value::as_str) == Some(section))
        .ok_or(Error::InvalidRoute)?;
    let protocol = listener
        .get("protocol")
        .and_then(Value::as_str)
        .ok_or(Error::InvalidRoute)?;
    let listener_port = listener
        .get("port")
        .and_then(Value::as_u64)
        .ok_or(Error::InvalidRoute)?;
    if listener_port == 0 || listener_port > u16::MAX as u64 {
        return Err(Error::InvalidRoute);
    }
    let expected_listener = match kind {
        HTTP_ROUTE => matches!(protocol, "HTTP" | "HTTPS"),
        TCP_ROUTE => protocol == "TCP",
        UDP_ROUTE => protocol == "UDP",
        _ => false,
    };
    if !expected_listener || !allowed_route(listener, kind, route_ns, gw_ns, namespaces) {
        return Err(Error::InvalidRoute);
    }
    let rules = spec
        .get("rules")
        .and_then(Value::as_array)
        .ok_or(Error::InvalidRoute)?;
    if rules.len() != 1 {
        return Err(Error::InvalidRoute);
    }
    let rule = &rules[0];
    if rule
        .get("filters")
        .is_some_and(|v| !v.as_array().is_some_and(Vec::is_empty))
    {
        return Err(Error::InvalidRoute);
    }
    if kind == HTTP_ROUTE && !supported_matches(rule.get("matches")) {
        return Err(Error::InvalidRoute);
    }
    if kind != HTTP_ROUTE
        && rule
            .get("matches")
            .is_some_and(|m| !m.as_array().is_some_and(Vec::is_empty))
    {
        return Err(Error::InvalidRoute);
    }
    let backends = rule
        .get("backendRefs")
        .and_then(Value::as_array)
        .ok_or(Error::InvalidRoute)?;
    if backends.len() != 1 {
        return Err(Error::InvalidRoute);
    }
    let backend = &backends[0];
    if backend
        .get("kind")
        .and_then(Value::as_str)
        .is_some_and(|v| v != "Service")
        || backend
            .get("group")
            .and_then(Value::as_str)
            .is_some_and(|v| !v.is_empty())
    {
        return Err(Error::InvalidRoute);
    }
    let svc_name = backend
        .get("name")
        .and_then(Value::as_str)
        .ok_or(Error::InvalidRoute)?;
    let svc_ns = backend
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or(route_ns);
    let svc_port = backend
        .get("port")
        .and_then(Value::as_u64)
        .ok_or(Error::InvalidRoute)?;
    if svc_port == 0 || svc_port > u16::MAX as u64 {
        return Err(Error::InvalidRoute);
    }
    if svc_ns != route_ns
        && !reference_allowed(grants, svc_ns, route_ns, kind, "Service", Some(svc_name))
    {
        return Err(Error::InvalidRoute);
    }
    let service = services
        .get(&(svc_ns.to_owned(), svc_name.to_owned()))
        .ok_or(Error::InvalidRoute)?;
    if service
        .pointer("/spec/ports")
        .and_then(Value::as_array)
        .is_none_or(|ps| {
            !ps.iter()
                .any(|p| p.get("port").and_then(Value::as_u64) == Some(svc_port))
        })
    {
        return Err(Error::InvalidRoute);
    }
    let address = service
        .pointer("/spec/clusterIP")
        .and_then(Value::as_str)
        .ok_or(Error::InvalidRoute)?;
    let ip = address.parse::<IpAddr>().map_err(|_| Error::InvalidRoute)?;
    if matches!(ip, IpAddr::V4(v) if v.is_unspecified())
        || matches!(ip, IpAddr::V6(v) if v.is_unspecified())
    {
        return Err(Error::InvalidRoute);
    }
    let consent = metadata
        .pointer("/annotations/dev.bunny-hole~1allow-private-network")
        .and_then(Value::as_str)
        == Some("true");
    let binding = if kind == HTTP_ROUTE {
        let hosts = spec
            .get("hostnames")
            .and_then(Value::as_array)
            .ok_or(Error::InvalidRoute)?;
        if hosts.len() != 1 {
            return Err(Error::InvalidRoute);
        }
        let host = hosts[0].as_str().ok_or(Error::InvalidRoute)?;
        Binding::Http {
            hostname: host.to_owned(),
        }
    } else if kind == TCP_ROUTE {
        Binding::Tcp {
            public_port: Some(listener_port as u16),
        }
    } else {
        Binding::Udp {
            public_port: Some(listener_port as u16),
        }
    };
    let route = RouteDeclaration {
        binding,
        destination: SocketAddr::new(ip, svc_port as u16),
        private_network: consent,
        persistent: true,
    };
    let key = RouteKey {
        adapter: Adapter::Kubernetes,
        scope_id: scope.into(),
        resource_uid: uid.into(),
        route_name: format!("{route_ns}/{gw_ns}/{gw_uid}/{section}"),
    };
    Ok(Some(ControllerCommand::new(key, generation, route)))
}

fn supported_matches(value: Option<&Value>) -> bool {
    let Some(value) = value else { return true };
    let Some(matches) = value.as_array() else {
        return false;
    };
    matches.len() == 1
        && matches[0].as_object().is_some_and(|m| {
            m.len() == 1
                && m.get("path")
                    .and_then(|p| p.get("type"))
                    .and_then(Value::as_str)
                    == Some("PathPrefix")
                && m.get("path")
                    .and_then(|p| p.get("value"))
                    .and_then(Value::as_str)
                    == Some("/")
        })
}

fn allowed_route(
    listener: &Value,
    kind: &str,
    route_ns: &str,
    gw_ns: &str,
    namespaces: &BTreeMap<String, Value>,
) -> bool {
    let allowed = listener
        .pointer("/allowedRoutes/kinds")
        .and_then(Value::as_array)
        .is_some_and(|kinds| {
            kinds
                .iter()
                .any(|k| k.get("kind").and_then(Value::as_str) == Some(kind))
        });
    if !allowed {
        return false;
    }
    match listener
        .pointer("/allowedRoutes/namespaces/from")
        .and_then(Value::as_str)
        .unwrap_or("Same")
    {
        "All" => true,
        "Same" => route_ns == gw_ns,
        "Selector" => {
            let selector = listener
                .pointer("/allowedRoutes/namespaces/selector/matchLabels")
                .and_then(Value::as_object);
            let labels = namespaces
                .get(route_ns)
                .and_then(|n| n.pointer("/metadata/labels"))
                .and_then(Value::as_object);
            selector
                .zip(labels)
                .is_some_and(|(s, l)| s.iter().all(|(k, v)| l.get(k) == Some(v)))
        }
        _ => false,
    }
}

fn reference_allowed(
    grants: &[Value],
    target_ns: &str,
    source_ns: &str,
    source_kind: &str,
    target_kind: &str,
    target_name: Option<&str>,
) -> bool {
    grants.iter().any(|grant| {
        grant.pointer("/metadata/namespace").and_then(Value::as_str) == Some(target_ns)
            && grant
                .pointer("/spec/from")
                .and_then(Value::as_array)
                .is_some_and(|from| {
                    from.iter().any(|f| {
                        f.get("namespace").and_then(Value::as_str) == Some(source_ns)
                            && f.get("kind").and_then(Value::as_str) == Some(source_kind)
                    })
                })
            && grant
                .pointer("/spec/to")
                .and_then(Value::as_array)
                .is_some_and(|to| {
                    to.iter().any(|t| {
                        t.get("kind").and_then(Value::as_str) == Some(target_kind)
                            && (t.get("name").is_none()
                                || t.get("name").and_then(Value::as_str) == target_name)
                    })
                })
    })
}

/// A helper used by status writers to make omission explicit. The library does not
/// mutate Kubernetes status or RBAC; the embedding controller owns those operations.
pub fn condition_json(
    condition: &str,
    reason: &str,
    message: &str,
    observed_generation: u64,
) -> Value {
    json!({"type":condition,"status":if condition == "Programmed" {"True"} else {"False"},"reason":reason,"message":message,"observedGeneration":observed_generation})
}

pub fn namespace_scope(resources: &[Value], expected_namespace: &str) -> Vec<Value> {
    resources
        .iter()
        .filter(|v| {
            v.pointer("/metadata/namespace").and_then(Value::as_str) == Some(expected_namespace)
        })
        .cloned()
        .collect()
}

pub fn explicit_listener_names(listener: &Value) -> BTreeSet<String> {
    listener
        .pointer("/spec/listeners")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect()
}
