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
/// successful empty list. Read only the named namespaces.
pub fn discover(
    scope: &str,
    gateway_class: &str,
    allowed_namespaces: &BTreeSet<String>,
) -> Snapshot<ControllerCommand> {
    discover_with(scope, gateway_class, allowed_namespaces, |args| {
        run_json_command("kubectl", args)
    })
}

fn discover_with(
    scope: &str,
    gateway_class: &str,
    allowed_namespaces: &BTreeSet<String>,
    read: impl FnMut(&[&str]) -> Result<Value, String>,
) -> Snapshot<ControllerCommand> {
    discover_inventory(
        scope,
        gateway_class,
        allowed_namespaces,
        read,
        &mut BTreeMap::new(),
    )
}

pub type Inventory = BTreeMap<&'static str, Value>;

/// Return the exact inventory used for this reconciliation. Never re-list
/// objects before patching as that could misattribute outcomes to a new UID.
pub fn discover_for_status(
    scope: &str,
    gateway_class: &str,
    allowed_namespaces: &BTreeSet<String>,
) -> (Snapshot<ControllerCommand>, Inventory) {
    let mut docs = Inventory::new();
    let snapshot = discover_inventory(
        scope,
        gateway_class,
        allowed_namespaces,
        |args| run_json_command("kubectl", args),
        &mut docs,
    );
    (snapshot, docs)
}

pub fn discover_with_reader(
    scope: &str,
    gateway_class: &str,
    allowed_namespaces: &BTreeSet<String>,
    mut read: impl FnMut(&str, &str) -> Result<Value, String>,
) -> (Snapshot<ControllerCommand>, Inventory) {
    let mut docs = Inventory::new();
    let snapshot = discover_inventory_by_kind(
        scope,
        gateway_class,
        allowed_namespaces,
        &mut read,
        &mut docs,
    );
    (snapshot, docs)
}

fn discover_inventory(
    scope: &str,
    gateway_class: &str,
    allowed_namespaces: &BTreeSet<String>,
    mut read: impl FnMut(&[&str]) -> Result<Value, String>,
    inventory: &mut Inventory,
) -> Snapshot<ControllerCommand> {
    discover_inventory_by_kind(
        scope,
        gateway_class,
        allowed_namespaces,
        |kind, ns| {
            let resource = if kind == "services" {
                kind.to_owned()
            } else {
                format!("{kind}.gateway.networking.k8s.io")
            };
            if kind == "namespaces" {
                read(&["get", "namespace", ns, "-o", "json"])
            } else {
                read(&["get", &resource, "--namespace", ns, "-o", "json"])
            }
        },
        inventory,
    )
}

fn discover_inventory_by_kind(
    scope: &str,
    gateway_class: &str,
    allowed_namespaces: &BTreeSet<String>,
    mut read: impl FnMut(&str, &str) -> Result<Value, String>,
    inventory: &mut Inventory,
) -> Snapshot<ControllerCommand> {
    if !valid_namespace_scope(allowed_namespaces) {
        return Snapshot::Unavailable("invalid namespace scope".into());
    }
    let mut docs = BTreeMap::new();
    let mut budget = 8 * 1024 * 1024usize;
    for kind in [
        "gateways",
        "httproutes",
        "tcproutes",
        "udproutes",
        "services",
        "referencegrants",
        "namespaces",
    ] {
        let mut items = Vec::new();
        for ns in allowed_namespaces {
            let Ok(value) = read(kind, ns) else {
                return Snapshot::Unavailable("Kubernetes discovery failed".into());
            };
            let Some(left) = budget.checked_sub(value.to_string().len()) else {
                return Snapshot::Unavailable("Kubernetes snapshot too large".into());
            };
            budget = left;
            if kind == "namespaces" {
                if value.pointer("/metadata/name").and_then(Value::as_str) != Some(ns) {
                    return Snapshot::Unavailable("namespace mismatch".into());
                }
                items.push(value);
            } else {
                let Some(list) = value.get("items").and_then(Value::as_array) else {
                    return Snapshot::Unavailable("invalid Kubernetes list".into());
                };
                if list
                    .iter()
                    .any(|v| v.pointer("/metadata/namespace").and_then(Value::as_str) != Some(ns))
                {
                    return Snapshot::Unavailable("namespace mismatch".into());
                }
                items.extend(list.iter().cloned());
            }
        }
        docs.insert(kind, json!({"items":items}));
    }
    let snapshot = parse_documents(scope, gateway_class, allowed_namespaces, &docs, Vec::new());
    if snapshot.authoritative() || matches!(snapshot, Snapshot::Restricted { .. }) {
        *inventory = docs;
    }
    snapshot
}

fn valid_namespace_scope(namespaces: &BTreeSet<String>) -> bool {
    (1..=16).contains(&namespaces.len())
        && namespaces.iter().all(|name| {
            (1..=63).contains(&name.len())
                && !name.starts_with('-')
                && !name.ends_with('-')
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn resource_identity(item: &Value, cluster_scoped: bool) -> Option<(&str, &str)> {
    let name = item
        .pointer("/metadata/name")?
        .as_str()
        .filter(|s| !s.is_empty())?;
    if cluster_scoped {
        return item
            .pointer("/metadata/namespace")
            .is_none()
            .then_some(("", name));
    }
    let namespace = item
        .pointer("/metadata/namespace")?
        .as_str()
        .filter(|s| !s.is_empty())?;
    Some((namespace, name))
}

pub fn parse_documents(
    scope: &str,
    gateway_class: &str,
    allowed_namespaces: &BTreeSet<String>,
    docs: &BTreeMap<&str, Value>,
    mut errors: Vec<String>,
) -> Snapshot<ControllerCommand> {
    if scope.is_empty() || gateway_class.is_empty() || !valid_namespace_scope(allowed_namespaces) {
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
                let cluster_scoped = kind == "namespaces";
                let mut identities = BTreeSet::new();
                for item in items {
                    let Some((namespace, name)) = resource_identity(item, cluster_scoped) else {
                        return Snapshot::Unavailable(format!("{kind} resource identity invalid"));
                    };
                    let scoped_name = if cluster_scoped { name } else { namespace };
                    if !allowed_namespaces.contains(scoped_name)
                        || !identities.insert((namespace, name))
                    {
                        return Snapshot::Unavailable(format!("{kind} scope or identity conflict"));
                    }
                    if kind == "gateways"
                        && item
                            .pointer("/spec/gatewayClassName")
                            .and_then(Value::as_str)
                            .is_none_or(str::is_empty)
                    {
                        return Snapshot::Unavailable("invalid Gateway class".into());
                    }
                }
                if cluster_scoped && identities.len() != allowed_namespaces.len() {
                    errors.push("namespace list incomplete".into());
                }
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

    let inventory_complete = errors.is_empty();
    let mut withdrawn = BTreeMap::new();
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
                &mut withdrawn,
            ) {
                Ok(Some(command)) => commands.push(command),
                Ok(None) => {}
                Err(_) => errors.push(format!("{kind} rejected by Gateway API subset")),
            }
        }
    }
    if inventory_complete && !withdrawn.is_empty() {
        Snapshot::Restricted {
            items: commands,
            withdrawn,
        }
    } else if errors.is_empty() {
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
    withdrawn: &mut BTreeMap<RouteKey, u64>,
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
        .is_some_and(|group| group.as_str() != Some("gateway.networking.k8s.io"))
        || parent
            .get("kind")
            .is_some_and(|kind| kind.as_str() != Some("Gateway"))
    {
        return Err(Error::InvalidRoute);
    }
    let gw_name = parent
        .get("name")
        .and_then(Value::as_str)
        .ok_or(Error::InvalidRoute)?;
    let gw_ns = parent
        .get("namespace")
        .map_or(Some(route_ns), Value::as_str)
        .ok_or(Error::InvalidRoute)?;
    let section = parent
        .get("sectionName")
        .and_then(Value::as_str)
        .ok_or(Error::InvalidRoute)?;
    if !allowed_namespaces.contains(gw_ns) {
        return Err(Error::InvalidRoute);
    }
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
    let gw_uid = gateway
        .pointer("/metadata/uid")
        .and_then(Value::as_str)
        .ok_or(Error::InvalidIdentity)?;
    let key = RouteKey {
        adapter: Adapter::Kubernetes,
        scope_id: scope.into(),
        resource_uid: uid.into(),
        route_name: format!("{route_ns}/{gw_ns}/{gw_uid}/{section}"),
    };
    if gw_ns != route_ns
        && !reference_allowed(grants, gw_ns, route_ns, kind, "Gateway", Some(gw_name))
    {
        withdrawn.insert(key, generation);
        return Ok(None);
    }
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
    if listener_port == 0
        || listener_port > u16::MAX as u64
        || parent
            .get("port")
            .is_some_and(|p| p.as_u64() != Some(listener_port))
    {
        return Err(Error::InvalidRoute);
    }
    let expected_listener = match kind {
        HTTP_ROUTE => matches!(protocol, "HTTP" | "HTTPS"),
        TCP_ROUTE => protocol == "TCP",
        UDP_ROUTE => protocol == "UDP",
        _ => false,
    };
    if !expected_listener {
        return Err(Error::InvalidRoute);
    }
    if !allowed_route(listener, kind, route_ns, gw_ns, namespaces) {
        withdrawn.insert(key, generation);
        return Ok(None);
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
        .get("filters")
        .is_some_and(|v| !v.as_array().is_some_and(Vec::is_empty))
        || backend.get("weight").is_some_and(|v| v.as_u64() != Some(1))
    {
        return Err(Error::InvalidRoute);
    }
    if backend
        .get("kind")
        .is_some_and(|v| v.as_str() != Some("Service"))
        || backend.get("group").is_some_and(|v| v.as_str() != Some(""))
    {
        return Err(Error::InvalidRoute);
    }
    let svc_name = backend
        .get("name")
        .and_then(Value::as_str)
        .ok_or(Error::InvalidRoute)?;
    let svc_ns = backend
        .get("namespace")
        .map_or(Some(route_ns), Value::as_str)
        .ok_or(Error::InvalidRoute)?;
    let svc_port = backend
        .get("port")
        .and_then(Value::as_u64)
        .ok_or(Error::InvalidRoute)?;
    if svc_port == 0 || svc_port > u16::MAX as u64 {
        return Err(Error::InvalidRoute);
    }
    if !allowed_namespaces.contains(svc_ns) {
        return Err(Error::InvalidRoute);
    }
    if svc_ns != route_ns
        && !reference_allowed(grants, svc_ns, route_ns, kind, "Service", Some(svc_name))
    {
        withdrawn.insert(key, generation);
        return Ok(None);
    }
    let service = services
        .get(&(svc_ns.to_owned(), svc_name.to_owned()))
        .ok_or(Error::InvalidRoute)?;
    if service
        .pointer("/spec/ports")
        .and_then(Value::as_array)
        .is_none_or(|ps| {
            !ps.iter().any(|p| {
                let protocol = if kind == UDP_ROUTE { "UDP" } else { "TCP" };
                p.get("port").and_then(Value::as_u64) == Some(svc_port)
                    && p.get("protocol")
                        .map_or(protocol == "TCP", |v| v.as_str() == Some(protocol))
            })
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
        .pointer("/annotations/dev.carrothole~1allow-private-network")
        .and_then(Value::as_str)
        == Some("true");
    if !consent && !ip.is_loopback() {
        withdrawn.insert(key, generation);
        return Ok(None);
    }
    let binding = if kind == HTTP_ROUTE {
        let hosts = spec
            .get("hostnames")
            .and_then(Value::as_array)
            .ok_or(Error::InvalidRoute)?;
        if hosts.len() != 1 {
            return Err(Error::InvalidRoute);
        }
        let host = hosts[0].as_str().ok_or(Error::InvalidRoute)?;
        if listener
            .get("hostname")
            .is_some_and(|h| h.as_str() != Some(host))
        {
            return Err(Error::InvalidRoute);
        }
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
            kinds.iter().any(|k| {
                k.get("kind").and_then(Value::as_str) == Some(kind)
                    && k.get("group")
                        .is_none_or(|v| v.as_str() == Some("gateway.networking.k8s.io"))
            })
        });
    if !allowed {
        return false;
    }
    match listener
        .pointer("/allowedRoutes/namespaces/from")
        .map_or(Some("Same"), Value::as_str)
    {
        Some("All") => true,
        Some("Same") => route_ns == gw_ns,
        Some("Selector") => {
            if listener
                .pointer("/allowedRoutes/namespaces/selector")
                .and_then(Value::as_object)
                .is_none_or(|s| s.len() != 1)
            {
                return false;
            }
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
                        f.get("group").and_then(Value::as_str) == Some("gateway.networking.k8s.io")
                            && f.get("namespace").and_then(Value::as_str) == Some(source_ns)
                            && f.get("kind").and_then(Value::as_str) == Some(source_kind)
                    })
                })
            && grant
                .pointer("/spec/to")
                .and_then(Value::as_array)
                .is_some_and(|to| {
                    to.iter().any(|t| {
                        t.get("group").and_then(Value::as_str)
                            == Some(if target_kind == "Service" {
                                ""
                            } else {
                                "gateway.networking.k8s.io"
                            })
                            && t.get("kind").and_then(Value::as_str) == Some(target_kind)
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn discovery_reads_only_configured_namespaces_and_rejects_foreign_results() {
        let allowed = BTreeSet::from(["app".to_owned()]);
        let mut count = 0;
        let empty = discover_with("test", "bunny", &allowed, |args| {
            count += 1;
            if args[1] == "namespace" {
                assert_eq!(args[2], "app");
                return Ok(json!({"metadata":{"name":"app"}}));
            }
            assert_eq!(&args[2..4], ["--namespace", "app"]);
            Ok(json!({"items":[]}))
        });
        assert_eq!(count, 7);
        assert!(empty.authoritative());
        let foreign = discover_with("test", "bunny", &allowed, |_| {
            Ok(json!({"items":[{"metadata":{"namespace":"other"}}]}))
        });
        assert!(!foreign.authoritative());
        let invalid = discover_with("test", "bunny", &BTreeSet::from(["-A".into()]), |_| {
            panic!("invalid namespace reached kubectl")
        });
        assert!(!invalid.authoritative());
    }
}
