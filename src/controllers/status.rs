//! Plans conditional writes to Gateway API Route status from a complete inventory.

use super::{Adapter, Condition, ControllerCommand, Outcome, Snapshot};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub const CONTROLLER_NAME: &str = "dev.bunny-hole/gateway-controller";

const ROUTE_RESOURCES: [(&str, &str); 3] = [
    ("httproutes", "httproutes.gateway.networking.k8s.io"),
    ("tcproutes", "tcproutes.gateway.networking.k8s.io"),
    ("udproutes", "udproutes.gateway.networking.k8s.io"),
];
const PARENT_LIMIT: usize = 32;
const PATCH_LIMIT: usize = 64;
const GATEWAY_GROUP: &str = "gateway.networking.k8s.io";

#[derive(Debug)]
pub struct RouteStatusPatch {
    pub resource: &'static str,
    pub namespace: String,
    pub name: String,
    pub patch: Value,
}

pub fn plan_patches(
    docs: &BTreeMap<&str, Value>,
    snapshot: &Snapshot<ControllerCommand>,
    outcomes: &[Outcome],
    now: &str,
) -> Vec<RouteStatusPatch> {
    let (Snapshot::Complete(commands)
    | Snapshot::Restricted {
        items: commands, ..
    }) = snapshot
    else {
        return Vec::new();
    };
    if !valid_timestamp(now) {
        return Vec::new();
    }
    let Some(gateways) = items(docs, "gateways") else {
        return Vec::new();
    };
    let mut inventory = Vec::new();
    let mut uids = BTreeSet::new();
    for (name, resource) in ROUTE_RESOURCES {
        let Some(routes) = items(docs, name) else {
            return Vec::new();
        };
        for route in routes {
            let Some(uid) = route.pointer("/metadata/uid").and_then(Value::as_str) else {
                return Vec::new();
            };
            if !uids.insert(uid) {
                return Vec::new();
            }
            inventory.push((uid, resource, route));
        }
    }

    let mut decisions = BTreeMap::new();
    for outcome in outcomes {
        decisions
            .entry(&outcome.key)
            .and_modify(|previous| *previous = None)
            .or_insert(Some(&outcome.condition));
    }

    let mut observed = BTreeMap::new();
    for command in commands
        .iter()
        .filter(|c| c.key.adapter == Adapter::Kubernetes)
    {
        let Some(Some(decision)) = decisions.get(&command.key) else {
            continue;
        };
        if observed
            .insert(
                command.key.resource_uid.as_str(),
                ((&command.key, command.revision), *decision),
            )
            .is_some()
        {
            return Vec::new();
        }
    }

    if let Snapshot::Restricted { withdrawn, .. } = snapshot {
        for (key, revision) in withdrawn {
            let Some(Some(decision)) = decisions.get(key) else {
                continue;
            };
            if !matches!(decision, Condition::Denied | Condition::Degraded)
                || observed
                    .insert(key.resource_uid.as_str(), ((key, *revision), *decision))
                    .is_some()
            {
                return Vec::new();
            }
        }
    }
    inventory
        .into_iter()
        .filter_map(|(uid, resource, route)| {
            let (command, decision) = observed.get(uid)?;
            plan_route(resource, route, gateways, command, decision, now)
        })
        .take(PATCH_LIMIT)
        .collect()
}

fn items<'a>(docs: &'a BTreeMap<&str, Value>, name: &str) -> Option<&'a [Value]> {
    Some(docs.get(name)?.get("items")?.as_array()?.as_slice())
}

#[derive(Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ParentRef<'a> {
    group: &'static str,
    kind: &'static str,
    namespace: &'a str,
    name: &'a str,
    section_name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
}

impl<'a> ParentRef<'a> {
    fn from_object(parent: &'a Value, route_namespace: &'a str) -> Option<Self> {
        if parent
            .get("group")
            .is_some_and(|v| v.as_str() != Some(GATEWAY_GROUP))
            || parent
                .get("kind")
                .is_some_and(|v| v.as_str() != Some("Gateway"))
        {
            return None;
        }
        let namespace = parent
            .get("namespace")
            .map_or(Some(route_namespace), Value::as_str)?;
        let name = parent.get("name")?.as_str()?;
        let section_name = parent.get("sectionName")?.as_str()?;
        let port = match parent.get("port") {
            Some(port) => Some(u16::try_from(port.as_u64()?).ok().filter(|p| *p != 0)?),
            None => None,
        };
        if !valid_name(namespace, 63) || !valid_name(name, 253) || !valid_name(section_name, 253) {
            return None;
        }
        Some(Self {
            group: GATEWAY_GROUP,
            kind: "Gateway",
            namespace,
            name,
            section_name,
            port,
        })
    }
}

fn plan_route(
    resource: &'static str,
    route: &Value,
    gateways: &[Value],
    (key, revision): &(&super::RouteKey, u64),
    decision: &Condition,
    now: &str,
) -> Option<RouteStatusPatch> {
    let uid = route.pointer("/metadata/uid")?.as_str()?;
    let name = route.pointer("/metadata/name")?.as_str()?;
    let namespace = route.pointer("/metadata/namespace")?.as_str()?;
    let version = route.pointer("/metadata/resourceVersion")?.as_str()?;
    let generation = route.pointer("/metadata/generation")?.as_u64()?;
    if uid != key.resource_uid
        || !valid_token(uid)
        || generation == 0
        || generation != *revision
        || !valid_token(version)
        || !valid_name(name, 253)
        || !valid_name(namespace, 63)
    {
        return None;
    }
    let [parent] = route.pointer("/spec/parentRefs")?.as_array()?.as_slice() else {
        return None;
    };
    let parent = ParentRef::from_object(parent, namespace)?;
    let gateway = gateways.iter().find(|gateway| {
        gateway.pointer("/metadata/name").and_then(Value::as_str) == Some(parent.name)
            && gateway
                .pointer("/metadata/namespace")
                .and_then(Value::as_str)
                == Some(parent.namespace)
    })?;
    let gateway_uid = gateway.pointer("/metadata/uid")?.as_str()?;
    if !valid_token(gateway_uid)
        || key.route_name
            != format!(
                "{namespace}/{}/{gateway_uid}/{}",
                parent.namespace, parent.section_name
            )
    {
        return None;
    }

    let old_parents = match route.get("status") {
        None => &[][..],
        Some(status) if status.is_object() => match status.get("parents") {
            None => &[][..],
            Some(parents) => parents.as_array()?.as_slice(),
        },
        Some(_) => return None,
    };
    if old_parents.len() > PARENT_LIMIT {
        return None;
    }
    let mut owned = None;
    for (index, entry) in old_parents.iter().enumerate() {
        if entry.get("controllerName").and_then(Value::as_str) == Some(CONTROLLER_NAME)
            && ParentRef::from_object(entry.get("parentRef")?, namespace)? == parent
        {
            if owned.is_some() {
                return None;
            }
            owned = Some((index, entry));
        }
    }
    let previous = owned.map(|(_, entry)| entry);
    let status = parent_status(parent, previous, decision, generation, now);
    if previous == Some(&status) {
        return None;
    }
    let update = match owned {
        Some((index, _)) => {
            json!({"op":"replace","path":format!("/status/parents/{index}"),"value":status})
        }
        None if old_parents.len() == PARENT_LIMIT => return None,
        None if route.pointer("/status/parents").is_some() => {
            json!({"op":"add","path":"/status/parents/-","value":status})
        }
        None if route.get("status").is_some() => {
            json!({"op":"add","path":"/status/parents","value":[status]})
        }
        None => json!({"op":"add","path":"/status","value":{"parents":[status]}}),
    };
    let patch = json!([
        {"op":"test","path":"/metadata/uid","value":uid},
        {"op":"test","path":"/metadata/generation","value":generation},
        {"op":"test","path":"/metadata/resourceVersion","value":version},
        update,
    ]);
    Some(RouteStatusPatch {
        resource,
        namespace: namespace.into(),
        name: name.into(),
        patch,
    })
}

fn parent_status(
    parent: ParentRef<'_>,
    previous: Option<&Value>,
    decision: &Condition,
    generation: u64,
    now: &str,
) -> Value {
    let (accepted, programmed) = match decision {
        Condition::Accepted => (
            ("True", "Accepted", "Route accepted"),
            ("False", "Pending", "Route is being reconciled"),
        ),
        Condition::PendingApproval => (
            ("True", "Accepted", "Route accepted"),
            ("False", "PendingApproval", "Host approval is pending"),
        ),
        Condition::Denied => (
            ("False", "PolicyDenied", "Route denied by policy"),
            ("False", "PolicyDenied", "Route denied by policy"),
        ),
        Condition::Degraded => (
            (
                "Unknown",
                "ReconcileError",
                "Route reconciliation is degraded",
            ),
            (
                "Unknown",
                "ReconcileError",
                "Route reconciliation is degraded",
            ),
        ),
        Condition::Programmed => (
            ("True", "Accepted", "Route accepted"),
            ("True", "Programmed", "Host reported the route active"),
        ),
    };
    let conditions = [
        ("Accepted", accepted),
        (
            "ResolvedRefs",
            (
                "True",
                "ResolvedRefs",
                "Gateway and backend references resolved",
            ),
        ),
        ("Programmed", programmed),
    ];
    let conditions = conditions.map(|(kind, (state, reason, message))| {
        // Kubernetes tracks transitions of the status value, independent of reason or generation.
        let transition = previous
            .and_then(|entry| entry.get("conditions"))
            .and_then(Value::as_array)
            .and_then(|all| {
                all.iter().find(|condition| {
                    condition.get("type").and_then(Value::as_str) == Some(kind)
                        && condition.get("status").and_then(Value::as_str) == Some(state)
                })
            })
            .and_then(|old| old.get("lastTransitionTime"))
            .and_then(Value::as_str)
            .filter(|value| valid_timestamp(value))
            .unwrap_or(now);
        json!({
            "type":kind, "status":state, "reason":reason, "message":message,
            "observedGeneration":generation, "lastTransitionTime":transition,
        })
    });
    json!({"controllerName":CONTROLLER_NAME,"parentRef":parent,"conditions":conditions})
}

fn valid_name(name: &str, limit: usize) -> bool {
    !name.is_empty()
        && name.len() <= limit
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 128
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

fn valid_timestamp(timestamp: &str) -> bool {
    let bytes = timestamp.as_bytes();
    bytes.len() == 20
        && bytes.iter().enumerate().all(|(i, b)| match i {
            4 | 7 => *b == b'-',
            10 => *b == b'T',
            13 | 16 => *b == b':',
            19 => *b == b'Z',
            _ => b.is_ascii_digit(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controllers::{Binding, RouteDeclaration, RouteKey};

    const FIRST: &str = "2026-12-17T00:00:00Z";
    const LATER: &str = "2026-12-18T00:00:00Z";

    fn fixture() -> (
        BTreeMap<&'static str, Value>,
        Snapshot<ControllerCommand>,
        Vec<Outcome>,
    ) {
        let docs = BTreeMap::from([
            (
                "gateways",
                json!({"items":[{"metadata":{"uid":"gateway-uid","namespace":"app","name":"edge"}}]}),
            ),
            (
                "httproutes",
                json!({"items":[{
                    "metadata":{"uid":"route-uid","generation":2,"resourceVersion":"40","namespace":"app","name":"web"},
                    "spec":{"parentRefs":[{"name":"edge","sectionName":"https"}]}
                }]}),
            ),
            ("tcproutes", json!({"items":[]})),
            ("udproutes", json!({"items":[]})),
        ]);
        let key = RouteKey {
            adapter: Adapter::Kubernetes,
            scope_id: "cluster".into(),
            resource_uid: "route-uid".into(),
            route_name: "app/app/gateway-uid/https".into(),
        };
        let observed = Snapshot::Complete(vec![ControllerCommand::new(
            key.clone(),
            2,
            RouteDeclaration {
                binding: Binding::Http {
                    hostname: "web.example.test".into(),
                },
                destination: "10.0.0.10:3000".parse().unwrap(),
                private_network: true,
                persistent: true,
            },
        )]);
        let outcomes = vec![Outcome {
            key,
            condition: Condition::PendingApproval,
            message: "private runtime metadata must not reach status",
        }];
        (docs, observed, outcomes)
    }

    #[test]
    fn withdrawal_replaces_programmed_status_only_after_removal() {
        let (docs, _, mut outcomes) = fixture();
        let revoked = Snapshot::Restricted {
            items: vec![],
            withdrawn: BTreeMap::from([(outcomes[0].key.clone(), 2)]),
        };
        assert!(plan_patches(&docs, &revoked, &[], LATER).is_empty());
        outcomes[0].condition = Condition::Denied;
        let patches = plan_patches(&docs, &revoked, &outcomes, LATER);
        assert_eq!(patches.len(), 1);
        assert_eq!(
            patches[0].patch[3]["value"]["parents"][0]["conditions"][2]["status"],
            "False"
        );
    }

    #[test]
    fn pins_status_write_to_observed_route_and_preserves_other_parents() {
        let (mut docs, observed, outcomes) = fixture();
        docs.get_mut("httproutes").unwrap()["items"][0]["status"] = json!({"parents":[{
            "controllerName":"other.test/controller","parentRef":{"name":"edge","sectionName":"https"},"conditions":[]
        }]});
        let plans = plan_patches(&docs, &observed, &outcomes, FIRST);
        assert_eq!(plans.len(), 1);
        let plan = &plans[0];
        assert_eq!(plan.resource, "httproutes.gateway.networking.k8s.io");
        assert_eq!(
            (plan.namespace.as_str(), plan.name.as_str()),
            ("app", "web")
        );
        assert_eq!(
            plan.patch[0],
            json!({"op":"test","path":"/metadata/uid","value":"route-uid"})
        );
        assert_eq!(
            plan.patch[1],
            json!({"op":"test","path":"/metadata/generation","value":2})
        );
        assert_eq!(
            plan.patch[2],
            json!({"op":"test","path":"/metadata/resourceVersion","value":"40"})
        );
        assert_eq!(plan.patch[3]["path"], "/status/parents/-");
        assert_eq!(plan.patch[3]["value"]["controllerName"], CONTROLLER_NAME);
        assert!(!plan.patch.to_string().contains(outcomes[0].message));
    }

    #[test]
    fn unchanged_status_is_noop_and_only_changed_conditions_get_new_time() {
        let (mut docs, observed, mut outcomes) = fixture();
        let initial = plan_patches(&docs, &observed, &outcomes, FIRST);
        docs.get_mut("httproutes").unwrap()["items"][0]["status"] =
            initial[0].patch[3]["value"].clone();
        assert!(plan_patches(&docs, &observed, &outcomes, LATER).is_empty());

        outcomes[0].condition = Condition::Programmed;
        let plans = plan_patches(&docs, &observed, &outcomes, LATER);
        assert_eq!(plans[0].patch[3]["path"], "/status/parents/0");
        let conditions = plans[0].patch[3]["value"]["conditions"].as_array().unwrap();
        assert_eq!(conditions[0]["lastTransitionTime"], FIRST);
        assert_eq!(conditions[1]["lastTransitionTime"], FIRST);
        assert_eq!(conditions[2]["lastTransitionTime"], LATER);
        assert_eq!(conditions[2]["status"], "True");
    }

    #[test]
    fn skips_partial_discovery_stale_generation_and_invalid_observed_metadata() {
        let (mut docs, observed, outcomes) = fixture();
        let partial = Snapshot::Partial {
            items: observed.items().to_vec(),
            errors: vec!["failed list".into()],
        };
        assert!(plan_patches(&docs, &partial, &outcomes, FIRST).is_empty());
        for (field, invalid) in [
            ("generation", json!(3)),
            ("resourceVersion", Value::Null),
            ("uid", json!("replacement")),
            ("name", json!("--patch")),
            ("namespace", json!("other")),
        ] {
            let metadata = &mut docs.get_mut("httproutes").unwrap()["items"][0]["metadata"];
            let previous = metadata[field].take();
            metadata[field] = invalid;
            assert!(
                plan_patches(&docs, &observed, &outcomes, FIRST).is_empty(),
                "{field}"
            );
            docs.get_mut("httproutes").unwrap()["items"][0]["metadata"][field] = previous;
        }
    }

    #[test]
    fn skips_full_or_ambiguous_parent_lists() {
        let (mut docs, observed, outcomes) = fixture();
        docs.get_mut("httproutes").unwrap()["items"][0]["status"] = json!({"parents":
            (0..PARENT_LIMIT)
                .map(|index| json!({"controllerName":"other.test/controller","parentRef":{"name":format!("gateway-{index}")}}))
                .collect::<Vec<_>>()
        });
        assert!(plan_patches(&docs, &observed, &outcomes, FIRST).is_empty());
        let parents = &mut docs.get_mut("httproutes").unwrap()["items"][0]["status"]["parents"];
        let duplicate = json!({"controllerName":CONTROLLER_NAME,"parentRef":{"name":"edge","sectionName":"https"}});
        *parents = json!([duplicate, duplicate]);
        assert!(plan_patches(&docs, &observed, &outcomes, FIRST).is_empty());
    }
}
