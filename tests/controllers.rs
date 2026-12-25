#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use carrothole::controllers::{
    Adapter, ApplyState, Binding, Condition, ControllerCommand, Executor, PrivateRoutes,
    Reconciler, RouteDeclaration, RouteKey, Snapshot, compose, kubernetes,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

fn compose_doc() -> Value {
    json!({
        "name":"sample",
        "services":{
            "api":{"labels":{
                "dev.carrothole.routes.api.protocol":"http",
                "dev.carrothole.routes.api.name":"api",
                "dev.carrothole.routes.api.target-port":"3000"
            }},
            "game":{"labels":[
                "dev.carrothole.routes.game.protocol=udp",
                "dev.carrothole.routes.game.public-port=30000",
                "dev.carrothole.routes.game.target-port=27015"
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
        "dev.carrothole.routes.api.protocol=http",
        "dev.carrothole.routes.api.protocol=tcp"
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
      "metadata":{"name":"api","namespace":"app","uid":"route-1","generation":3,"annotations":{"dev.carrothole/allow-private-network":"true"}},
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
        &PrivateRoutes::new(),
        &mut executor,
    );
    assert!(outcome.iter().any(|o| o.condition == Condition::Denied));
    assert!(executor.applied.is_empty());
    let grants = PrivateRoutes::from([(command.key.clone(), command.route.clone())]);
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
        &PrivateRoutes::new(),
        &mut executor,
    );
    reconciler.reconcile(
        "project",
        Snapshot::Partial {
            items: vec![],
            errors: vec!["one list failed".into()],
        },
        &PrivateRoutes::new(),
        &mut executor,
    );
    reconciler.reconcile(
        "project",
        Snapshot::Unavailable("daemon stopped".into()),
        &PrivateRoutes::new(),
        &mut executor,
    );
    assert!(executor.removed.is_empty());
    reconciler.reconcile(
        "project",
        Snapshot::Complete(vec![]),
        &PrivateRoutes::new(),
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
        &PrivateRoutes::new(),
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
            &PrivateRoutes::new(),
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
                &PrivateRoutes::new(),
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
            &PrivateRoutes::new(),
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
        &PrivateRoutes::new(),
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
            "/items/0/spec/parentRefs/0",
            json!({"namespace":42}),
        ),
        (
            "httproutes",
            "/items/0/spec/rules/0/backendRefs/0",
            json!({"kind":true}),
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

#[test]
fn discovery_rejects_malformed_or_ambiguous_snapshot_identities() {
    for (resource, invalid) in [
        ("gateways", json!({"metadata":{"namespace":"app"}})),
        (
            "services",
            json!({"metadata":{"name":"api","namespace":"foreign"}}),
        ),
        (
            "services",
            json!({"metadata":{"name":"api","namespace":"app"}}),
        ),
        ("namespaces", json!({"metadata":{"name":"other"}})),
    ] {
        let mut docs = k8s_docs();
        docs.get_mut(resource).unwrap()["items"]
            .as_array_mut()
            .unwrap()
            .push(invalid);
        let snapshot =
            kubernetes::parse_documents("cluster-a", "bunny", &namespaces(), &docs, vec![]);
        assert!(!snapshot.authoritative());
        assert!(snapshot.items().is_empty());
    }
}

#[test]
fn compose_invalid_service_and_replica_settings_are_never_authoritative() {
    for service in [
        json!(false),
        json!({"scale":2}),
        json!({"deploy":{"replicas":"1"}}),
        json!({"deploy":{"mode":"global"}}),
    ] {
        let mut docs = compose_doc();
        if let Some(fields) = service.as_object() {
            docs["services"]["api"]
                .as_object_mut()
                .unwrap()
                .extend(fields.clone());
        } else {
            docs["services"]["api"] = service;
        }
        let snapshot = compose::parse_config(&docs, "sample", "example.test", 1);
        assert!(!snapshot.authoritative());
        assert_eq!(snapshot.items().len(), 1);
        assert_eq!(snapshot.items()[0].key.route_name, "game");
    }
}

#[test]
fn unchanged_route_generation_keeps_operation_across_restart_and_fences_stale_input() {
    let first = loopback_command("service", "api", 1);
    let next = loopback_command("service", "api", 2);
    let grants = PrivateRoutes::new();
    let mut executor = Recording::default();
    let mut reconciler = Reconciler::default();
    for command in [&first, &next] {
        reconciler.reconcile(
            "project",
            Snapshot::Complete(vec![command.clone()]),
            &grants,
            &mut executor,
        );
    }
    assert_eq!(executor.applied.len(), 2);
    assert_eq!(executor.applied[1].revision, 2);
    assert_eq!(executor.applied[1].operation_id, first.operation_id);
    let mut reconciler = Reconciler::from_state(reconciler.state()).unwrap();
    let stale = reconciler.reconcile(
        "project",
        Snapshot::Complete(vec![first.clone()]),
        &grants,
        &mut executor,
    );
    assert!(
        stale
            .iter()
            .any(|outcome| outcome.message == "stale revision")
    );
    assert_eq!(executor.applied.len(), 2);
    reconciler.reconcile(
        "project",
        Snapshot::Complete(vec![]),
        &grants,
        &mut executor,
    );
    assert_eq!(executor.removed[0].operation_id, first.operation_id);
}

#[test]
fn compose_reappearing_route_gets_a_new_operation_after_journal_reload() {
    use std::os::unix::fs::DirBuilderExt;

    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).unwrap();
    let dir = std::env::temp_dir().join(format!(
        "carrothole-controller-{:032x}",
        u128::from_be_bytes(nonce)
    ));
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let journal = dir.join("journal");
    let grants = PrivateRoutes::new();
    let mut executor = Recording::default();
    let first = loopback_command("service", "api", 1);
    let mut reconciler = Reconciler::default();
    for desired in [vec![first.clone()], vec![]] {
        reconciler.reconcile_durable(
            "project",
            Snapshot::Complete(desired),
            &grants,
            &mut executor,
            &journal,
        );
    }
    let restored = carrothole::controllers::load_journal(&journal).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    assert!(restored.state().is_empty());
    assert_eq!(executor.removed, vec![first.clone()]);
    let snapshot = compose::assign_revisions(Snapshot::Complete(vec![first.clone()]), &restored);
    assert_eq!(snapshot.items()[0].revision, 2);
    assert_ne!(snapshot.items()[0].operation_id, first.operation_id);
}

#[test]
fn unavailable_apply_does_not_remove_other_routes() {
    struct Offline;
    impl Executor for Offline {
        type Failure = ();
        fn apply(&mut self, _: &ControllerCommand) -> Result<ApplyState, Self::Failure> {
            Err(())
        }
        fn remove(&mut self, _: &ControllerCommand) -> Result<(), Self::Failure> {
            panic!("removal attempted during failed reconcile")
        }
    }

    let existing = loopback_command("a", "api", 1);
    let replacement = loopback_command("b", "other", 1);
    let mut reconciler = Reconciler::from_state(vec![existing.clone()]).unwrap();
    let outcomes = reconciler.reconcile(
        "project",
        Snapshot::Complete(vec![replacement]),
        &PrivateRoutes::new(),
        &mut Offline,
    );
    assert!(
        outcomes
            .iter()
            .any(|outcome| outcome.condition == Condition::Degraded)
    );
    assert!(reconciler.state().contains(&existing));
}

#[test]
fn private_allowlist_requires_exact_resource_protocol_endpoint_and_destination() {
    let docs = k8s_docs();
    let snapshot = kubernetes::parse_documents("cluster-a", "bunny", &namespaces(), &docs, vec![]);
    let command = snapshot.items()[0].clone();
    assert!(command.route.private_network);
    let grants = PrivateRoutes::from([(command.key.clone(), command.route.clone())]);

    let mut changed_key = command.key.clone();
    changed_key.resource_uid = "replacement".into();
    let mut changed_adapter = command.key.clone();
    changed_adapter.adapter = Adapter::Compose;
    let mut changed_scope = command.key.clone();
    changed_scope.scope_id = "cluster-b".into();
    let mut changed_name = command.key.clone();
    changed_name.route_name.push_str("-other");

    let mut changed_routes = Vec::new();
    for destination in ["10.0.0.11:3000", "10.0.0.10:3001", "169.254.169.254:3000"] {
        changed_routes.push(RouteDeclaration {
            destination: destination.parse().unwrap(),
            ..command.route.clone()
        });
    }
    for binding in [
        Binding::Http {
            hostname: "other.example.test".into(),
        },
        Binding::Tcp {
            public_port: Some(3000),
        },
    ] {
        changed_routes.push(RouteDeclaration {
            binding,
            ..command.route.clone()
        });
    }
    changed_routes.push(RouteDeclaration {
        private_network: false,
        ..command.route.clone()
    });
    let cases = changed_routes
        .into_iter()
        .map(|route| ControllerCommand::new(command.key.clone(), 1, route))
        .chain(
            [changed_key, changed_adapter, changed_scope, changed_name]
                .into_iter()
                .map(|key| ControllerCommand::new(key, 1, command.route.clone())),
        );
    for changed in cases {
        let scope = changed.key.scope_id.clone();
        let mut executor = Recording::default();
        let outcomes = Reconciler::default().reconcile(
            &scope,
            Snapshot::Complete(vec![changed]),
            &grants,
            &mut executor,
        );
        assert!(
            outcomes
                .iter()
                .any(|outcome| outcome.condition == Condition::Denied)
        );
        assert!(executor.applied.is_empty());
    }
}

#[test]
fn private_allowlist_file_requires_private_regular_file_and_exact_entries() {
    use carrothole::controllers::load_private_routes;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).unwrap();
    let dir = std::env::temp_dir().join(format!(
        "carrothole-private-routes-{:032x}",
        u128::from_be_bytes(nonce)
    ));
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let file = dir.join("routes");
    let link = dir.join("link");
    let key = RouteKey {
        adapter: Adapter::Compose,
        scope_id: "project".into(),
        resource_uid: "project/service".into(),
        route_name: "api".into(),
    };
    let route = RouteDeclaration {
        binding: Binding::Tcp {
            public_port: Some(2222),
        },
        destination: "192.168.10.2:22".parse().unwrap(),
        private_network: true,
        persistent: true,
    };
    let entry = json!({"key": key, "route": route});
    let write = |entries: Value| {
        std::fs::write(&file, entries.to_string()).unwrap();
    };
    write(json!([entry]));
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        load_private_routes(&file, Adapter::Compose, "project").unwrap(),
        PrivateRoutes::from([(key, route)])
    );
    assert!(load_private_routes(&file, Adapter::Compose, "other").is_err());
    assert!(load_private_routes(&file, Adapter::Kubernetes, "project").is_err());
    symlink(&file, &link).unwrap();
    assert!(load_private_routes(&link, Adapter::Compose, "project").is_err());
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(load_private_routes(&file, Adapter::Compose, "project").is_err());
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(load_private_routes(&file, Adapter::Compose, "project").is_err());
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    write(json!([entry, entry]));
    assert!(load_private_routes(&file, Adapter::Compose, "project").is_err());
    for destination in ["[fd00::2]:22", "169.254.169.254:22", "127.0.0.1:22"] {
        let mut invalid = entry.clone();
        invalid["route"]["destination"] = json!(destination);
        write(json!([invalid]));
        assert!(load_private_routes(&file, Adapter::Compose, "project").is_err());
    }
    let mut allocation = entry;
    allocation["route"]["binding"]["public_port"] = Value::Null;
    write(json!([allocation]));
    assert!(load_private_routes(&file, Adapter::Compose, "project").is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn authoritative_policy_withdrawal_stops_only_the_current_route() {
    for case in ["grant", "listener", "consent"] {
        let mut docs = k8s_docs();
        let mut scope = namespaces();
        if case == "grant" {
            scope.insert("backend".into());
            docs.get_mut("namespaces").unwrap()["items"]
                .as_array_mut()
                .unwrap()
                .push(json!({"metadata":{"name":"backend"}}));
            docs.get_mut("services").unwrap()["items"][0]["metadata"]["namespace"] =
                json!("backend");
            docs.get_mut("httproutes").unwrap()["items"][0]["spec"]["rules"][0]["backendRefs"][0]
                ["namespace"] = json!("backend");
            docs.get_mut("referencegrants").unwrap()["items"] = json!([{"metadata":{"namespace":"backend","name":"permit"},"spec":{"from":[{"group":"gateway.networking.k8s.io","kind":"HTTPRoute","namespace":"app"}],"to":[{"group":"","kind":"Service","name":"api"}]}}]);
        }
        let parse = |docs: &BTreeMap<&str, Value>| {
            kubernetes::parse_documents("demo", "bunny", &scope, docs, vec![])
        };
        let original = parse(&docs).items()[0].clone();
        let grants = PrivateRoutes::from([(original.key.clone(), original.route.clone())]);
        let mut state = Reconciler::default();
        let mut exec = Recording::default();
        state.reconcile("demo", parse(&docs), &grants, &mut exec);
        assert_eq!(exec.applied.len(), 1);
        match case {
            "grant" => docs.get_mut("referencegrants").unwrap()["items"] = json!([]),
            "listener" => {
                docs.get_mut("gateways").unwrap()["items"][0]["spec"]["listeners"][0]["allowedRoutes"]
                    ["kinds"] = json!([{"kind":"UDPRoute"}])
            }
            _ => {
                docs.get_mut("httproutes").unwrap()["items"][0]["metadata"]["annotations"] =
                    json!({})
            }
        }
        let mut partial = docs.clone();
        partial.remove("referencegrants");
        state.reconcile("demo", parse(&partial), &grants, &mut exec);
        assert!(exec.removed.is_empty());
        let mut stale = docs.clone();
        stale.get_mut("httproutes").unwrap()["items"][0]["metadata"]["generation"] = json!(2);
        state.reconcile("demo", parse(&stale), &grants, &mut exec);
        assert!(exec.removed.is_empty());
        state.reconcile("demo", parse(&docs), &grants, &mut exec);
        assert_eq!(exec.removed, [original], "{case}");
    }
}

#[test]
fn controller_replaces_persistent_http_route_atomically_and_retains_on_refusal() {
    struct Swapping {
        applied: Vec<ControllerCommand>,
        replaced: Vec<(ControllerCommand, ControllerCommand)>,
        removed: Vec<ControllerCommand>,
        next_replace: Result<ApplyState, ()>,
    }
    impl Executor for Swapping {
        type Failure = ();
        fn apply(&mut self, command: &ControllerCommand) -> Result<ApplyState, ()> {
            self.applied.push(command.clone());
            Ok(ApplyState::Active)
        }
        fn remove(&mut self, command: &ControllerCommand) -> Result<(), ()> {
            self.removed.push(command.clone());
            Ok(())
        }
        fn replace(
            &mut self,
            old: &ControllerCommand,
            new: &ControllerCommand,
        ) -> Option<Result<ApplyState, ()>> {
            self.replaced.push((old.clone(), new.clone()));
            Some(self.next_replace.clone())
        }
    }
    let mut reconciler = Reconciler::default();
    let mut exec = Swapping {
        applied: vec![],
        replaced: vec![],
        removed: vec![],
        next_replace: Ok(ApplyState::Denied),
    };
    let initial = loopback_command("service", "api", 1);
    reconciler.reconcile(
        "project",
        Snapshot::Complete(vec![initial.clone()]),
        &PrivateRoutes::new(),
        &mut exec,
    );
    let updated = ControllerCommand::new(
        initial.key.clone(),
        2,
        RouteDeclaration {
            destination: "127.0.0.1:3001".parse().unwrap(),
            ..initial.route.clone()
        },
    );
    // Denied replacement keeps the original route active without removing it.
    let denied = reconciler.reconcile(
        "project",
        Snapshot::Complete(vec![updated.clone()]),
        &PrivateRoutes::new(),
        &mut exec,
    );
    assert!(denied.iter().any(|o| o.condition == Condition::Denied));
    assert_eq!(reconciler.state(), std::slice::from_ref(&initial));
    assert!(exec.removed.is_empty());

    // Changing the public hostname is never treated as an in-place HTTP swap.
    let renamed = ControllerCommand::new(
        initial.key.clone(),
        3,
        RouteDeclaration {
            binding: Binding::Http {
                hostname: "other.example.test".into(),
            },
            ..initial.route.clone()
        },
    );
    let host_change = reconciler.reconcile(
        "project",
        Snapshot::Complete(vec![renamed]),
        &PrivateRoutes::new(),
        &mut exec,
    );
    assert!(host_change.iter().any(|o| {
        o.condition == Condition::Denied
            && o.message == "route replacement requires host atomic swap"
    }));
    assert_eq!(exec.replaced.len(), 1);

    // Approved atomic replacement updates the reconciled state to the new revision and operation.
    exec.next_replace = Ok(ApplyState::Active);
    let swapped = reconciler.reconcile(
        "project",
        Snapshot::Complete(vec![updated.clone()]),
        &PrivateRoutes::new(),
        &mut exec,
    );
    assert!(swapped.iter().any(|o| o.condition == Condition::Programmed));
    assert_eq!(reconciler.state(), [updated]);
    assert!(exec.removed.is_empty());
}
