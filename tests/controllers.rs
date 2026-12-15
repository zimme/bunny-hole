use bunny_hole::controllers::{
    Adapter, ApplyState, Binding, Condition, ControllerCommand, Executor, Reconciler,
    RouteDeclaration, RouteKey, Snapshot, compose, kubernetes,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

fn compose_doc() -> Value {
    json!({
        "name":"sample",
        "services":{
            "api":{"labels":{
                "dev.bunny-hole.routes.api.protocol":"http",
                "dev.bunny-hole.routes.api.name":"api",
                "dev.bunny-hole.routes.api.target-port":"3000"
            }},
            "game":{"labels":[
                "dev.bunny-hole.routes.game.protocol=udp",
                "dev.bunny-hole.routes.game.public-port=30000",
                "dev.bunny-hole.routes.game.target-port=27015"
            ]}
        }
    })
}

#[test]
fn compose_parses_only_scoped_single_replica_explicit_routes() {
    let Snapshot::Complete(routes) =
        compose::parse_config(&compose_doc(), "sample", "example.test", 1)
    else {
        panic!("expected complete snapshot")
    };
    assert_eq!(routes.len(), 2);
    let http = routes
        .iter()
        .find(|r| {
            r.route.binding
                == (Binding::Http {
                    hostname: "api.example.test".into(),
                })
        })
        .unwrap();
    assert_eq!(http.route.destination.to_string(), "127.0.0.1:3000");
    assert!(http.route.persistent);
    let udp = routes
        .iter()
        .find(|r| {
            matches!(
                r.route.binding,
                Binding::Udp {
                    public_port: Some(30000)
                }
            )
        })
        .unwrap();
    assert_eq!(udp.route.destination.to_string(), "127.0.0.1:27015");
    assert!(matches!(
        compose::parse_config(&compose_doc(), "other", "example.test", 1),
        Snapshot::Unavailable(_)
    ));
    assert!(matches!(
        compose::parse_config(&compose_doc(), "sample", "example.test", 0),
        Snapshot::Unavailable(_)
    ));
}

#[test]
fn compose_duplicate_labels_and_replicas_are_partial_not_empty() {
    let mut doc = compose_doc();
    doc["services"]["api"]["labels"] = json!([
        "dev.bunny-hole.routes.api.protocol=http",
        "dev.bunny-hole.routes.api.protocol=tcp"
    ]);
    doc["services"]["game"]["deploy"]["replicas"] = json!(2);
    let Snapshot::Partial { items, errors } =
        compose::parse_config(&doc, "sample", "example.test", 2)
    else {
        panic!("expected partial")
    };
    assert!(items.is_empty());
    assert_eq!(errors.len(), 2);
}

fn k8s_docs() -> BTreeMap<&'static str, Value> {
    let route = json!({
      "metadata":{"name":"api","namespace":"app","uid":"route-1","generation":3,"annotations":{"dev.bunny-hole/allow-private-network":"true"}},
      "spec":{"parentRefs":[{"name":"edge","namespace":"app","sectionName":"web"}],"hostnames":["api.example.test"],"rules":[{"matches":[{"path":{"type":"PathPrefix","value":"/"}}],"backendRefs":[{"name":"api","port":3000}]}]}
    });
    BTreeMap::from([
        (
            "gateways",
            json!({"items":[{"metadata":{"name":"edge","namespace":"app","uid":"gateway-1"},"spec":{"gatewayClassName":"bunny","listeners":[{"name":"web","port":443,"protocol":"HTTPS","allowedRoutes":{"namespaces":{"from":"Same"},"kinds":[{"kind":"HTTPRoute"}]}}]}}]}),
        ),
        ("httproutes", json!({"items":[route]})),
        ("tcproutes", json!({"items":[]})),
        ("udproutes", json!({"items":[]})),
        (
            "services",
            json!({"items":[{"metadata":{"name":"api","namespace":"app"},"spec":{"clusterIP":"10.0.0.10","ports":[{"port":3000}]}}]}),
        ),
        (
            "namespaces",
            json!({"items":[{"metadata":{"name":"app","labels":{}}}]}),
        ),
        ("referencegrants", json!({"items":[]})),
    ])
}

fn namespaces() -> BTreeSet<String> {
    BTreeSet::from(["app".into()])
}

#[test]
fn kubernetes_maps_supported_route_and_requires_private_grant_at_reconcile() {
    let docs = k8s_docs();
    let Snapshot::Complete(routes) =
        kubernetes::parse_documents("cluster-a", "bunny", &namespaces(), &docs, vec![])
    else {
        panic!("expected complete snapshot")
    };
    assert_eq!(routes.len(), 1);
    let command = &routes[0];
    assert_eq!(command.revision, 3);
    assert_eq!(command.key.scope_id, "cluster-a");
    assert!(command.route.private_network);
    assert_eq!(command.route.destination.to_string(), "10.0.0.10:3000");
    let mut reconciler = Reconciler::default();
    let mut executor = Recording::default();
    let outcome = reconciler.reconcile(
        "cluster-a",
        Snapshot::Complete(routes.clone()),
        &BTreeSet::new(),
        &mut executor,
    );
    assert!(outcome.iter().any(|o| o.condition == Condition::Denied));
    assert!(executor.applied.is_empty());
    let grants = BTreeSet::from([command.key.clone()]);
    let outcome = reconciler.reconcile(
        "cluster-a",
        Snapshot::Complete(routes),
        &grants,
        &mut executor,
    );
    assert!(
        outcome
            .iter()
            .any(|o| o.condition == Condition::PendingApproval)
    );
    assert_eq!(executor.applied.len(), 1);
}

#[test]
fn malformed_kubernetes_list_is_partial_but_authoritative_empty_is_complete() {
    let mut docs = k8s_docs();
    docs.insert("httproutes", json!({"items":"not-an-array"}));
    assert!(matches!(
        kubernetes::parse_documents("cluster", "bunny", &namespaces(), &docs, vec![]),
        Snapshot::Partial { .. }
    ));
    docs.insert("httproutes", json!({"items":[]}));
    assert!(matches!(
        kubernetes::parse_documents("cluster", "bunny", &namespaces(), &docs, vec![]),
        Snapshot::Complete(_)
    ));
    docs.remove("services");
    assert!(matches!(
        kubernetes::parse_documents("cluster", "bunny", &namespaces(), &docs, vec![]),
        Snapshot::Partial { .. }
    ));
}

#[test]
fn kubernetes_rejects_filters_multiple_backends_and_wrong_listener_kind() {
    let mut docs = k8s_docs();
    docs.get_mut("httproutes").unwrap()["items"][0]["spec"]["rules"][0]["filters"] =
        json!([{"type":"RequestHeaderModifier"}]);
    assert!(
        matches!(kubernetes::parse_documents("cluster", "bunny", &namespaces(), &docs, vec![]), Snapshot::Partial { items, .. } if items.is_empty())
    );
    let mut docs = k8s_docs();
    docs.get_mut("httproutes").unwrap()["items"][0]["spec"]["rules"][0]["backendRefs"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"other","port":3001}));
    assert!(
        matches!(kubernetes::parse_documents("cluster", "bunny", &namespaces(), &docs, vec![]), Snapshot::Partial { items, .. } if items.is_empty())
    );
    let mut docs = k8s_docs();
    docs.get_mut("gateways").unwrap()["items"][0]["spec"]["listeners"][0]["protocol"] =
        json!("TCP");
    assert!(
        matches!(kubernetes::parse_documents("cluster", "bunny", &namespaces(), &docs, vec![]), Snapshot::Partial { items, .. } if items.is_empty())
    );
}

#[derive(Default)]
struct Recording {
    applied: Vec<ControllerCommand>,
    removed: Vec<ControllerCommand>,
}
impl Executor for Recording {
    type Failure = ();
    fn apply(&mut self, command: &ControllerCommand) -> Result<ApplyState, Self::Failure> {
        self.applied.push(command.clone());
        Ok(ApplyState::Pending)
    }
    fn remove(&mut self, command: &ControllerCommand) -> Result<(), Self::Failure> {
        self.removed.push(command.clone());
        Ok(())
    }
}

fn loopback_command(uid: &str, name: &str, revision: u64) -> ControllerCommand {
    ControllerCommand::new(
        RouteKey {
            adapter: Adapter::Compose,
            scope_id: "project".into(),
            resource_uid: uid.into(),
            route_name: name.into(),
        },
        revision,
        RouteDeclaration {
            binding: Binding::Http {
                hostname: format!("{name}.example.test"),
            },
            destination: "127.0.0.1:3000".parse().unwrap(),
            private_network: false,
            persistent: true,
        },
    )
}

#[test]
fn partial_and_unavailable_discovery_never_delete_and_complete_empty_does() {
    let mut reconciler = Reconciler::default();
    let mut executor = Recording::default();
    let first = loopback_command("service-a", "api", 1);
    reconciler.reconcile(
        "project",
        Snapshot::Complete(vec![first.clone()]),
        &BTreeSet::new(),
        &mut executor,
    );
    reconciler.reconcile(
        "project",
        Snapshot::Partial {
            items: vec![],
            errors: vec!["one list failed".into()],
        },
        &BTreeSet::new(),
        &mut executor,
    );
    reconciler.reconcile(
        "project",
        Snapshot::Unavailable("daemon stopped".into()),
        &BTreeSet::new(),
        &mut executor,
    );
    assert!(executor.removed.is_empty());
    reconciler.reconcile(
        "project",
        Snapshot::Complete(vec![]),
        &BTreeSet::new(),
        &mut executor,
    );
    assert_eq!(executor.removed, vec![first]);
}

#[test]
fn stale_revisions_same_revision_edits_duplicate_bindings_and_scope_mismatch_fail_closed() {
    let mut reconciler = Reconciler::default();
    let mut executor = Recording::default();
    let initial = loopback_command("service", "api", 4);
    reconciler.reconcile(
        "project",
        Snapshot::Complete(vec![initial.clone()]),
        &BTreeSet::new(),
        &mut executor,
    );
    let changed_same_revision = ControllerCommand::new(
        initial.key.clone(),
        4,
        RouteDeclaration {
            destination: "127.0.0.1:3001".parse().unwrap(),
            ..initial.route.clone()
        },
    );
    let changed_new_revision = ControllerCommand::new(
        initial.key.clone(),
        5,
        RouteDeclaration {
            destination: "127.0.0.1:3001".parse().unwrap(),
            ..initial.route.clone()
        },
    );
    let stale = loopback_command("service", "api", 3);
    let dup = loopback_command("other", "other", 1);
    // Exercise each revision in its own authoritative listing. Multiple
    // versions of one identity in a single listing are rejected earlier.
    let mut outcome = Vec::new();
    for change in [changed_same_revision, changed_new_revision, stale] {
        outcome.extend(reconciler.reconcile(
            "project",
            Snapshot::Complete(vec![change, dup.clone()]),
            &BTreeSet::new(),
            &mut executor,
        ));
    }
    assert!(
        outcome
            .iter()
            .any(|o| o.condition == Condition::Denied && o.message == "revision conflict")
    );
    assert!(
        outcome
            .iter()
            .any(|o| o.condition == Condition::Degraded && o.message == "stale revision")
    );
    assert!(outcome.iter().any(|o| o.condition == Condition::Denied
        && o.message == "route replacement requires host atomic swap"));
    assert!(executor.applied.len() >= 2); // unchanged existing route is rechecked idempotently
    let wrong = loopback_command("third", "x", 1);
    assert!(
        reconciler
            .reconcile(
                "elsewhere",
                Snapshot::Complete(vec![wrong]),
                &BTreeSet::new(),
                &mut executor
            )
            .iter()
            .any(|o| o.condition == Condition::Denied)
    );
}

#[test]
fn private_route_requires_both_consent_and_external_grant() {
    let route = RouteDeclaration {
        binding: Binding::Tcp {
            public_port: Some(2222),
        },
        destination: "10.0.0.2:22".parse().unwrap(),
        private_network: true,
        persistent: true,
    };
    // The local daemon currently addresses only IPv4 localhost. A
    // declaration must never be silently redirected from another address.
    for address in ["127.0.0.2:22", "[::1]:22"] {
        let alternate = RouteDeclaration {
            destination: address.parse().unwrap(),
            private_network: false,
            ..route.clone()
        };
        assert!(alternate.validate(false).is_err());
    }
    assert!(route.validate(false).is_err());
    assert!(route.validate(true).is_ok());
    assert!(
        RouteDeclaration {
            private_network: false,
            ..route
        }
        .validate(true)
        .is_err()
    );
}

#[test]
fn journal_failure_blocks_retries_and_duplicate_identities_stay_denied() {
    let mut reconciler = Reconciler::default();
    let mut executor = Recording::default();
    let command = loopback_command("service", "api", 1);
    for _ in 0..2 {
        reconciler.reconcile_durable(
            "project",
            Snapshot::Complete(vec![command.clone()]),
            &BTreeSet::new(),
            &mut executor,
            std::path::Path::new("/dev/null/journal"),
        );
        assert!(executor.applied.is_empty());
    }
    let mut changed = command.route.clone();
    changed.binding = Binding::Http {
        hostname: "other.example.test".into(),
    };
    let third = ControllerCommand::new(command.key.clone(), 3, changed);
    reconciler.reconcile(
        "project",
        Snapshot::Complete(vec![command.clone(), command, third]),
        &BTreeSet::new(),
        &mut executor,
    );
    assert!(executor.applied.is_empty());
}

#[test]
fn gateway_constraints_cannot_be_ignored_when_translating_routes() {
    for (resource, pointer, value) in [
        (
            "gateways",
            "/items/0/spec/listeners/0",
            json!({"hostname":"wrong.example.test"}),
        ),
        (
            "gateways",
            "/items/0/spec/listeners/0/allowedRoutes/kinds/0",
            json!({"group":"foreign.test"}),
        ),
        (
            "gateways",
            "/items/0/spec/listeners/0/allowedRoutes",
            json!({"namespaces":{"from":"Selector","selector":{"matchLabels":{},"matchExpressions":[{"key":"team","operator":"Exists"}]}}}),
        ),
        (
            "httproutes",
            "/items/0/spec/parentRefs/0",
            json!({"port":8443}),
        ),
        (
            "httproutes",
            "/items/0/spec/rules/0/backendRefs/0",
            json!({"filters":[{"type":"ExtensionRef"}]}),
        ),
        (
            "httproutes",
            "/items/0/spec/rules/0/backendRefs/0",
            json!({"weight":0}),
        ),
        (
            "services",
            "/items/0/spec/ports/0",
            json!({"protocol":"UDP"}),
        ),
    ] {
        let mut docs = k8s_docs();
        docs.get_mut(resource)
            .unwrap()
            .pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .extend(value.as_object().unwrap().clone());
        let snapshot =
            kubernetes::parse_documents("cluster-a", "bunny", &namespaces(), &docs, vec![]);
        assert!(
            !snapshot.authoritative() && snapshot.items().is_empty(),
            "{resource} {pointer}"
        );
    }
}
