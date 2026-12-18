use bunny_hole::{
    client::commands::{self, PersistentRoute, PersistentStatus},
    config::ConnectorConfig,
    controllers::{
        self, Adapter, ApplyState, ControllerCommand, Executor, PrivateRoutes, Reconciler, Snapshot,
    },
    policy::OperationId,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr},
    num::NonZeroU16,
    process::ExitCode,
    time::Duration,
};

struct DaemonExecutor {
    config: ConnectorConfig,
    zone: String,
    runtime: tokio::runtime::Runtime,
}

impl DaemonExecutor {
    fn new(config: ConnectorConfig, zone: String) -> Result<Self, &'static str> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| "connector runtime unavailable")?;
        Ok(Self {
            config,
            zone,
            runtime,
        })
    }

    fn route(&self, command: &ControllerCommand) -> Result<PersistentRoute, ()> {
        let local = NonZeroU16::new(command.route.destination.port()).ok_or(())?;
        let private_ip = match (
            command.route.private_network,
            command.route.destination.ip(),
        ) {
            (false, IpAddr::V4(ip)) if ip == Ipv4Addr::LOCALHOST => None,
            (true, IpAddr::V4(ip)) if ip.is_private() => Some(ip),
            _ => return Err(()),
        };
        match &command.route.binding {
            controllers::Binding::Http { hostname } => {
                let suffix = format!(".{}", self.zone);
                let label = hostname
                    .strip_suffix(&suffix)
                    .filter(|s| !s.contains('.'))
                    .ok_or(())?;
                Ok(PersistentRoute::Http {
                    local,
                    name: label.into(),
                    zone: self.zone.clone(),
                    private_ip,
                })
            }
            controllers::Binding::Udp {
                public_port: Some(public),
            } => {
                let public = NonZeroU16::new(*public).ok_or(())?;
                Ok(PersistentRoute::Udp {
                    local,
                    public,
                    private_ip,
                })
            }
            controllers::Binding::Tcp {
                public_port: Some(public),
            } => {
                let public = NonZeroU16::new(*public).ok_or(())?;
                Ok(PersistentRoute::Tcp {
                    local,
                    public,
                    private_ip,
                })
            }
            _ => Err(()),
        }
    }

    fn ensure(&mut self, command: &ControllerCommand) -> Result<ApplyState, ()> {
        let route = self.route(command)?;
        let operation = OperationId::parse(&command.operation_id).ok_or(())?;
        let (request, status) = self
            .runtime
            .block_on(commands::prepare_persistent(&self.config, operation, route))
            .map_err(|_| ())?;
        match status {
            PersistentStatus::Awaiting => Ok(ApplyState::Pending),
            PersistentStatus::Approved => match self
                .runtime
                .block_on(commands::start_persistent(&self.config, request))
                .map_err(|_| ())?
            {
                PersistentStatus::Active => Ok(ApplyState::Active),
                PersistentStatus::Awaiting | PersistentStatus::Approved => Ok(ApplyState::Pending),
                _ => Ok(ApplyState::Denied),
            },
            PersistentStatus::Active => Ok(ApplyState::Active),
            PersistentStatus::Denied
            | PersistentStatus::Expired
            | PersistentStatus::Revoked
            | PersistentStatus::Released => Ok(ApplyState::Denied),
        }
    }

    fn release(&mut self, command: &ControllerCommand) -> Result<(), ()> {
        let route = self.route(command)?;
        let operation = OperationId::parse(&command.operation_id).ok_or(())?;
        let (request, status) = self
            .runtime
            .block_on(commands::prepare_persistent(&self.config, operation, route))
            .map_err(|_| ())?;
        if matches!(
            status,
            PersistentStatus::Released
                | PersistentStatus::Denied
                | PersistentStatus::Expired
                | PersistentStatus::Revoked
        ) {
            return Ok(());
        }
        match self
            .runtime
            .block_on(commands::stop_persistent(&self.config, request))
            .map_err(|_| ())?
        {
            PersistentStatus::Released
            | PersistentStatus::Denied
            | PersistentStatus::Expired
            | PersistentStatus::Revoked => Ok(()),
            PersistentStatus::Awaiting | PersistentStatus::Approved | PersistentStatus::Active => {
                Err(())
            }
        }
    }
}

impl Executor for DaemonExecutor {
    type Failure = ();
    fn apply(&mut self, command: &ControllerCommand) -> Result<ApplyState, Self::Failure> {
        self.ensure(command)
    }
    fn remove(&mut self, command: &ControllerCommand) -> Result<(), Self::Failure> {
        self.release(command)
    }
}

enum Mode {
    Compose {
        project: String,
        zone: String,
        snapshot_file: Option<std::path::PathBuf>,
    },
    Kubernetes {
        scope: String,
        gateway_class: String,
        zone: String,
        namespaces: BTreeSet<String>,
        snapshot_file: Option<std::path::PathBuf>,
    },
}

struct Options {
    mode: Mode,
    private_routes_file: Option<std::path::PathBuf>,
}

fn parse_args(args: &[String]) -> Result<Options, &'static str> {
    let Some(kind) = args.first().map(String::as_str) else {
        return Err("expected compose or kubernetes mode");
    };
    let mut project = None;
    let mut scope = None;
    let mut gateway_class = None;
    let mut zone = None;
    let mut namespaces = BTreeSet::new();
    let mut snapshot_file = None;
    let mut private_routes_file = None;
    let mut i = 1;
    while i < args.len() {
        let flag = args[i].as_str();
        i += 1;
        let value = args.get(i).ok_or("missing option value")?.clone();
        i += 1;
        match flag {
            "--project" if project.replace(value.clone()).is_none() => {}
            "--scope" if scope.replace(value.clone()).is_none() => {}
            "--gateway-class" if gateway_class.replace(value.clone()).is_none() => {}
            "--zone" if zone.replace(value.clone()).is_none() => {}
            "--namespace" if namespaces.insert(value.clone()) => {}
            "--snapshot"
                if std::path::Path::new(&value).is_absolute()
                    && snapshot_file
                        .replace(std::path::PathBuf::from(&value))
                        .is_none() => {}
            "--private-routes"
                if std::path::Path::new(&value).is_absolute()
                    && private_routes_file
                        .replace(std::path::PathBuf::from(&value))
                        .is_none() => {}
            _ => return Err("unknown or duplicate option"),
        }
    }
    let mode = match kind {
        "compose" if scope.is_none() && gateway_class.is_none() && namespaces.is_empty() => {
            Ok(Mode::Compose {
                project: project.ok_or("--project is required")?,
                zone: zone.ok_or("--zone is required")?,
                snapshot_file,
            })
        }
        "kubernetes" if project.is_none() && !namespaces.is_empty() => Ok(Mode::Kubernetes {
            scope: scope.ok_or("--scope is required")?,
            gateway_class: gateway_class.ok_or("--gateway-class is required")?,
            zone: zone.ok_or("--zone is required")?,
            namespaces,
            snapshot_file,
        }),
        _ => Err("invalid controller options"),
    }?;
    Ok(Options {
        mode,
        private_routes_file,
    })
}

fn journal_path(state_dir: &std::path::Path, adapter: Adapter, scope: &str) -> std::path::PathBuf {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    digest.update(match adapter {
        Adapter::Compose => b"compose".as_slice(),
        Adapter::Kubernetes => b"kubernetes",
    });
    digest.update([0]);
    digest.update(scope.as_bytes());
    let hex = digest
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    state_dir.join(format!("controller-{hex}.json"))
}

fn validate_state(state: &Reconciler, adapter: Adapter, scope: &str) -> Result<(), &'static str> {
    if state
        .state()
        .iter()
        .all(|command| command.key.adapter == adapter && command.key.scope_id == scope)
    {
        Ok(())
    } else {
        Err("controller journal scope mismatch")
    }
}

fn poll(mode: &Mode, state: &Reconciler) -> Snapshot<ControllerCommand> {
    match mode {
        Mode::Compose {
            project,
            zone,
            snapshot_file,
        } => {
            if let Some(path) = snapshot_file {
                return match controllers::read_snapshot_file(path) {
                    Ok(value) => controllers::compose::assign_revisions(
                        controllers::compose::parse_config(&value, project, zone, 1),
                        state,
                    ),
                    Err(error) => Snapshot::Unavailable(error.into()),
                };
            }
            let raw = controllers::compose::discover(project, zone, 1);
            controllers::compose::assign_revisions(raw, state)
        }
        Mode::Kubernetes {
            scope,
            gateway_class,
            namespaces,
            snapshot_file,
            ..
        } => {
            if let Some(path) = snapshot_file {
                return match controllers::read_snapshot_file(path) {
                    Ok(serde_json::Value::Object(value)) => {
                        let docs = value
                            .iter()
                            .map(|(name, list)| (name.as_str(), list.clone()))
                            .collect();
                        controllers::kubernetes::parse_documents(
                            scope,
                            gateway_class,
                            namespaces,
                            &docs,
                            Vec::new(),
                        )
                    }
                    Ok(_) => Snapshot::Unavailable("invalid Kubernetes snapshot".into()),
                    Err(error) => Snapshot::Unavailable(error.into()),
                };
            }
            controllers::kubernetes::discover(scope, gateway_class, namespaces)
        }
    }
}

fn run(
    Options {
        mode,
        private_routes_file,
    }: Options,
) -> Result<(), &'static str> {
    let config = ConnectorConfig::from_lookup(|key| std::env::var(key).ok())
        .map_err(|_| "set a private absolute BUNNY_HOLE_STATE_DIR")?;
    let (adapter, scope, zone) = match &mode {
        Mode::Compose { project, zone, .. } => (Adapter::Compose, project.as_str(), zone.clone()),
        Mode::Kubernetes { scope, zone, .. } => (Adapter::Kubernetes, scope.as_str(), zone.clone()),
    };
    let path = journal_path(&config.state_dir, adapter, scope);
    let _lock = controllers::lock_journal(&path)?;
    let mut state = controllers::load_journal(&path)?;
    validate_state(&state, adapter, scope)?;
    let private_routes = match private_routes_file {
        Some(file) => controllers::load_private_routes(&file, adapter, scope)?,
        None => PrivateRoutes::new(),
    };
    if state.state().iter().any(|command| {
        command.route.private_network && private_routes.get(&command.key) != Some(&command.route)
    }) {
        return Err("private route configuration no longer covers the controller journal");
    }
    let mut executor = DaemonExecutor::new(config, zone)?;
    loop {
        let snapshot = poll(&mode, &state);
        let outcomes =
            state.reconcile_durable(scope, snapshot, &private_routes, &mut executor, &path);
        let degraded = outcomes
            .iter()
            .filter(|o| matches!(o.condition, controllers::Condition::Degraded))
            .count();
        let pending = outcomes
            .iter()
            .filter(|o| o.condition == controllers::Condition::PendingApproval)
            .count();
        let denied = outcomes
            .iter()
            .filter(|o| o.condition == controllers::Condition::Denied)
            .count();
        if degraded + pending + denied > 0 {
            eprintln!(
                "bunny-hole-controller: degraded={degraded} pending={pending} denied={denied}"
            );
        }
        std::thread::sleep(Duration::from_secs(3));
    }
}

fn main() -> ExitCode {
    let args: Result<Vec<String>, _> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect();
    let Ok(args) = args else {
        eprintln!("bunny-hole-controller: arguments must be valid UTF-8");
        return ExitCode::from(2);
    };
    if args.as_slice() == ["--help"] {
        println!(
            "Bunny Hole persistent route controller\n\nUsage\n  bunny-hole-controller compose --project <id> --zone <domain> [--snapshot <absolute-path>] [--private-routes <absolute-path>]\n  bunny-hole-controller kubernetes --scope <cluster-id> --gateway-class <name> --zone <domain> --namespace <name> [...] [--snapshot <absolute-path>] [--private-routes <absolute-path>]"
        );
        return ExitCode::SUCCESS;
    }
    let mode = match parse_args(&args) {
        Ok(mode) => mode,
        Err(error) => {
            eprintln!("bunny-hole-controller: {error}");
            return ExitCode::from(2);
        }
    };
    match run(mode) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("bunny-hole-controller: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_route_config_is_explicit_and_absolute() {
        let mut args = "compose --project demo --zone example.test --private-routes relative"
            .split_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert!(parse_args(&args).is_err());
        *args.last_mut().unwrap() = "/private/routes.json".into();
        let options = parse_args(&args).unwrap();
        assert_eq!(
            options.private_routes_file.as_deref(),
            Some(std::path::Path::new("/private/routes.json"))
        );
        args.extend(["--private-routes".into(), "/another".into()]);
        assert!(parse_args(&args).is_err());
    }

    #[test]
    fn private_destination_is_preserved_in_daemon_request() {
        let executor = DaemonExecutor::new(
            ConnectorConfig {
                state_dir: "/unused".into(),
                control_socket: "/unused/control.sock".into(),
            },
            "example.test".into(),
        )
        .unwrap();
        let key = controllers::RouteKey {
            adapter: Adapter::Compose,
            scope_id: "demo".into(),
            resource_uid: "demo/api".into(),
            route_name: "api".into(),
        };
        let route = controllers::RouteDeclaration {
            binding: controllers::Binding::Http {
                hostname: "api.example.test".into(),
            },
            destination: "192.168.10.2:3000".parse().unwrap(),
            private_network: true,
            persistent: true,
        };
        let request = executor
            .route(&ControllerCommand::new(key.clone(), 1, route.clone()))
            .unwrap();
        assert!(matches!(
            request,
            PersistentRoute::Http { local, private_ip: Some(ip), .. }
                if local.get() == 3000 && ip == Ipv4Addr::new(192, 168, 10, 2)
        ));
        assert!(
            executor
                .route(&ControllerCommand::new(
                    key,
                    1,
                    controllers::RouteDeclaration {
                        private_network: false,
                        ..route
                    },
                ))
                .is_err()
        );
    }

    #[test]
    fn snapshot_is_explicit_absolute_and_never_falls_back_to_discovery() {
        let mut args = "compose --project demo --zone example.test --snapshot relative"
            .split_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert!(parse_args(&args).is_err());
        *args.last_mut().unwrap() = "/dev/null/missing".into();
        let mode = parse_args(&args).unwrap();
        assert!(matches!(
            poll(&mode.mode, &Reconciler::default()),
            Snapshot::Unavailable(_)
        ));
        args.extend(["--snapshot".into(), "/another".into()]);
        assert!(parse_args(&args).is_err());
    }
}
