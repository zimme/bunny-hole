//! CLI entry point. Device enrollment and command dispatch.
use carrothole::cli::{Intent, parse_command};
use serde_json::json;
use std::{process::ExitCode, time::Duration};

const WAIT_TIMEOUT: Duration = Duration::from_secs(300);

const HELP: &str = "Carrothole

Usage
  carrothole login <domain-or-https-url> [--label <name>] [--json]
  carrothole connector [--wss|--quic]
  carrothole connector --trust-cert <absolute-public-der-path>
  carrothole owner-init [--json]
  carrothole owner-passkey
  carrothole http <local-port> [--name <label>] [--persistent] [--wait] [--json]
  carrothole tcp <local-port> [--public-port <port>] [--persistent] [--wait] [--json]
  carrothole udp <local-port> [--public-port <port>] [--persistent] [--wait] [--json]
  carrothole list [--json]
  carrothole status [number|request-id] [--json]
  carrothole start <number|request-id> [--wait] [--json]
  carrothole stop <number|request-id|--all> [--json]
  carrothole instructions [--json]

State defaults to ~/.carrothole (or $XDG_STATE_HOME/carrothole on Unix,
%LOCALAPPDATA%\\carrothole on Windows). Set CARROTHOLE_STATE_DIR to override.
After pairing, run one connector (auto-selects QUIC or falls back to WSS), then
request tunnels in another terminal.
A local port selects the service on this device. A public port requires a host grant.
Approval does not mean forwarding is live.
Use carrothole list (or ls) to view active tunnels and their numbers.
Pass either a tunnel number (e.g. 1) or full request ID (req_...) to status, start, or stop.
Use --wait to block until DNS/HTTPS publishing completes (and auto-start approved persistent routes).
Use --json for machine-readable output (recommended for AI agents and scripts).
Run carrothole instructions for setup, approval and security guidance.";

const INSTRUCTIONS: &str = "Safe setup
  State defaults to a private absolute directory (~/.carrothole or $XDG_STATE_HOME/carrothole
  on Unix; %LOCALAPPDATA%\\carrothole on Windows). Set CARROTHOLE_STATE_DIR to override.
  Keep it on persistent storage. It contains the device identity and pinned host.
  Run carrothole login example.com (optionally with --label <name> for dashboard clarity).
  Verify the displayed host fingerprint independently before typing yes.
  Ask the owner to compare the enrollment phrase and assign exact
  grant scopes in one dashboard step. Enrollment alone grants no routes.
  Agents must leave fingerprint confirmation, passkeys and signing to a human.
  Only the operator setting up a new host needs owner-init and owner-passkey.

Typical session (human or AI agent)
  carrothole status --json
  carrothole connector
  In a second terminal using the same state directory, choose a granted route:
  carrothole http 3000 --name api --wait --json
  carrothole tcp 25565 --public-port 25565 --wait --json
  carrothole udp 3784 --public-port 3784 --wait --json
  carrothole list --json
  carrothole stop <number-or-request-id|--all> --json

Run the connector
  Start exactly one foreground connector for this enrollment and state directory.
  Keep it running while using route commands. Local IPC accepts commands only from
  this OS user (Unix domain socket with peer-UID check on Linux/macOS; authenticated
  loopback TCP with owner-only ACL token file on Windows). A second connector cannot
  take over the same state directory.
  Plain carrothole connector tries QUIC if advertised and automatically falls back to WSS.
  Use --wss to force HTTPS WebSocket transport, --quic for direct QUIC only, or
  --trust-cert with the host's independently verified public DER certificate for direct QUIC.

Requesting routes
  The port after http/tcp/udp is the destination port on this device (loopback by
  default). It grants no public access. HTTP names and TCP/UDP protocol plus public
  ports require exact host grants (or a trusted HTTP zone grant for automatic subdomains).
  TCP/UDP --public-port asks for that exact port; omit it only when host policy
  explicitly allows allocation from granted ports.
  --persistent requests a persistent reservation; it does not bypass approval or grants.
  When integrated Bunny provisioning is enabled on the host, dynamic HTTP subdomains
  automatically provision DNS, Pull Zone hostname, and managed TLS (ForceSSL=true).
  Use carrothole-controller for declarative Docker Compose or Kubernetes Gateway API routes.

Decisions and forwarding
  A request may be pending owner approval, denied, publishing, or ready. Use
  carrothole list (or ls) to list active tunnels with their monotonic numbers, and
  status <number|request-id> --json to inspect one tunnel. Plain status reports enrollment
  and any tunnels on the running connector. Approval is not proof of forwarding. Use
  start <number|request-id> (or pass --wait) after approval, then wait for
  serving/listening before connecting. stop <number|request-id> releases the route.
  Temporary route state belongs to the foreground connector session; a connector restart
  loses pending temporary start context, so check status before retrying.

No command prints a private key. owner-init prints the 64-hex SHA-256 commitment to the
hybrid Ed25519 + ML-DSA-65 owner key; owner-passkey prints a one-time authorization signature.
Treat that proof as secret and use it only in the matching dashboard ceremony. Treat
enrollment phrases and host fingerprints as pairing information; do not put them in logs
or public tickets. See docs/development.md for runtime, transport and host provisioning.";

fn format_tunnels(tunnels: &[carrothole::client::TunnelSummary]) -> String {
    if tunnels.is_empty() {
        return "No active tunnels.".to_owned();
    }
    let num_w = tunnels
        .iter()
        .map(|t| t.number.to_string().len())
        .max()
        .unwrap_or(1)
        .max(1);
    let state_w = tunnels
        .iter()
        .map(|t| t.state.len())
        .max()
        .unwrap_or(5)
        .max(5);
    let pub_w = tunnels
        .iter()
        .map(|t| t.binding.len())
        .max()
        .unwrap_or(6)
        .max(6);
    let local_w = tunnels
        .iter()
        .map(|t| t.local.len())
        .max()
        .unwrap_or(5)
        .max(5);
    let mut out = format!(
        "{:<num_w$}  {:<state_w$}  {:<pub_w$}  {:<local_w$}  ID",
        "#", "STATE", "PUBLIC", "LOCAL"
    );
    for t in tunnels {
        out.push('\n');
        out.push_str(&format!(
            "{:<num_w$}  {:<state_w$}  {:<pub_w$}  {:<local_w$}  {}",
            t.number, t.state, t.binding, t.local, t.request_id
        ));
    }
    out
}

fn emit_error(json_mode: bool, error: &str) {
    if json_mode {
        eprintln!("{}", json!({"ok": false, "error": error}));
    } else if error == "connector unavailable" {
        eprintln!("carrothole: {error} (start it in another terminal with: carrothole connector)");
    } else {
        eprintln!("carrothole: {error}");
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Result<Vec<_>, _> = std::env::args_os()
        .skip(1)
        .map(|s| s.into_string())
        .collect();
    let Ok(args) = args else {
        eprintln!("carrothole: arguments must be valid UTF-8");
        return ExitCode::from(2);
    };
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["--version"] => println!("carrothole {}", env!("CARGO_PKG_VERSION")),
        ["--version", "--json"] | ["--json", "--version"] => {
            println!(
                "{}",
                json!({"ok": true, "version": env!("CARGO_PKG_VERSION")})
            );
        }
        [] | ["--help" | "-h"] => println!("{HELP}"),
        ["instructions"] => println!("{INSTRUCTIONS}"),
        ["instructions", "--json"] | ["--json", "instructions"] => {
            println!("{}", json!({"ok": true, "instructions": INSTRUCTIONS}));
        }
        ["connector"]
        | ["connector", "--wss"]
        | ["connector", "--quic"]
        | ["connector", "--trust-cert", _] => {
            let Ok(config) = carrothole::config::ConnectorConfig::from_lookup_or_default(|k| {
                std::env::var(k).ok()
            }) else {
                eprintln!("carrothole: connector requires a private absolute CARROTHOLE_STATE_DIR");
                return ExitCode::from(78);
            };
            let ready = |transport: carrothole::identity::descriptor::Transport| {
                let mode = match transport {
                    carrothole::identity::descriptor::Transport::Wss => "WSS",
                    carrothole::identity::descriptor::Transport::Quic => "QUIC",
                };
                println!(
                    "Connector authenticated ({mode}). List active tunnels with carrothole list."
                );
            };
            let result = match args.as_slice() {
                ["connector", "--trust-cert", path] => {
                    carrothole::client::connector::run(&config, std::path::Path::new(path), || {
                        ready(carrothole::identity::descriptor::Transport::Quic);
                    })
                    .await
                }
                ["connector", "--wss"] => {
                    carrothole::client::connector::run_discovered_wss(&config, || {
                        ready(carrothole::identity::descriptor::Transport::Wss);
                    })
                    .await
                }
                ["connector", "--quic"] => {
                    carrothole::client::connector::run_discovered(&config, || {
                        ready(carrothole::identity::descriptor::Transport::Quic);
                    })
                    .await
                }
                _ => carrothole::client::connector::run_discovered_auto(&config, ready).await,
            };
            if let Err(error) = result {
                eprintln!("carrothole: {error}");
                return ExitCode::from(69);
            }
        }
        ["owner-init"] | ["owner-init", "--json"] | ["--json", "owner-init"] => {
            use carrothole::client::bootstrap;
            let json_mode = args.contains(&"--json");
            let Ok(config) = carrothole::config::ConnectorConfig::from_lookup_or_default(|k| {
                std::env::var(k).ok()
            }) else {
                emit_error(json_mode, "set a private absolute CARROTHOLE_STATE_DIR");
                return ExitCode::from(78);
            };
            match bootstrap::initialize(&config.state_dir) {
                Ok(commitment) if json_mode => {
                    println!("{}", json!({"ok": true, "ownerPublicKey": commitment}));
                }
                Ok(commitment) => println!("{commitment}"),
                Err(error) => {
                    emit_error(json_mode, error);
                    return ExitCode::FAILURE;
                }
            }
        }
        ["owner-passkey"] => {
            use carrothole::client::bootstrap;
            use std::io::{BufRead, IsTerminal, Read};
            let Ok(config) = carrothole::config::ConnectorConfig::from_lookup_or_default(|k| {
                std::env::var(k).ok()
            }) else {
                eprintln!("carrothole: set a private absolute CARROTHOLE_STATE_DIR");
                return ExitCode::from(78);
            };
            let input = std::io::stdin();
            if !input.is_terminal() || !std::io::stdout().is_terminal() {
                eprintln!("carrothole: passkey authorization requires a private terminal");
                return ExitCode::from(78);
            }
            eprintln!("Paste the first passkey challenge from the dashboard.");
            let mut line = String::new();
            if input.lock().take(2049).read_line(&mut line).is_err() {
                return ExitCode::FAILURE;
            }
            let result = bootstrap::authorize(&config.state_dir, &line, |fingerprint| {
                eprintln!("Host fingerprint {fingerprint}");
                eprintln!(
                    "Compare with a trusted host fingerprint. Type yes to authorize the first passkey."
                );
                let mut answer = String::new();
                input.read_line(&mut answer).is_ok() && answer.trim() == "yes"
            });
            match result {
                Ok(value) => println!("{value}"),
                Err(error) => {
                    eprintln!("carrothole: {error}");
                    return ExitCode::FAILURE;
                }
            }
        }
        command => {
            let json_hint = command.contains(&"--json");
            match parse_command(command) {
                Err(error) => {
                    if json_hint {
                        emit_error(true, &format!("{error}. Run carrothole --help for usage."));
                    } else {
                        eprintln!("carrothole: {error}. Run carrothole --help for usage.");
                    }
                    return ExitCode::from(2);
                }
                Ok(parsed) => match parsed.intent {
                    Intent::Login { discovery, label } => {
                        let Ok(config) =
                            carrothole::config::ConnectorConfig::from_lookup_or_default(|k| {
                                std::env::var(k).ok()
                            })
                        else {
                            emit_error(
                                parsed.json,
                                "login requires a private absolute CARROTHOLE_STATE_DIR",
                            );
                            return ExitCode::from(78);
                        };
                        match carrothole::client::login(
                            &discovery,
                            &config.state_dir,
                            label.as_deref(),
                            confirm_host,
                        )
                        .await
                        {
                            Ok((id, phrase, device_label)) if parsed.json => {
                                println!(
                                    "{}",
                                    json!({
                                        "ok": true,
                                        "enrollmentId": id.to_string(),
                                        "label": device_label,
                                        "status": "pending",
                                        "verificationPhrase": phrase,
                                    })
                                );
                            }
                            Ok((id, phrase, device_label)) => {
                                println!("Pending enrollment {id} ({device_label})");
                                println!(
                                    "Compare this phrase with the owner before approval\n{phrase}"
                                );
                            }
                            Err(error) => {
                                emit_error(parsed.json, error);
                                return ExitCode::from(69);
                            }
                        }
                    }
                    Intent::List => {
                        let Ok(config) =
                            carrothole::config::ConnectorConfig::from_lookup_or_default(|k| {
                                std::env::var(k).ok()
                            })
                        else {
                            emit_error(
                                parsed.json,
                                "connector unavailable without CARROTHOLE_STATE_DIR",
                            );
                            return ExitCode::from(69);
                        };
                        match carrothole::client::list_tunnels(&config).await {
                            Ok(tunnels) if parsed.json => {
                                println!("{}", json!({"ok": true, "tunnels": tunnels}));
                            }
                            Ok(tunnels) => println!("{}", format_tunnels(&tunnels)),
                            Err(error) => {
                                emit_error(parsed.json, error);
                                return ExitCode::from(69);
                            }
                        }
                    }
                    Intent::Status => {
                        let Ok(config) =
                            carrothole::config::ConnectorConfig::from_lookup_or_default(|k| {
                                std::env::var(k).ok()
                            })
                        else {
                            emit_error(
                                parsed.json,
                                "enrollment status unavailable without CARROTHOLE_STATE_DIR",
                            );
                            return ExitCode::from(69);
                        };
                        match carrothole::client::status(&config.state_dir).await {
                            Ok((id, state)) => {
                                let (connector_running, tunnels) =
                                    match carrothole::client::list_tunnels(&config).await {
                                        Ok(list) => (true, list),
                                        Err(_) => (false, Vec::new()),
                                    };
                                if parsed.json {
                                    println!(
                                        "{}",
                                        json!({
                                            "ok": true,
                                            "enrollmentId": id.to_string(),
                                            "status": state,
                                            "connectorRunning": connector_running,
                                            "tunnels": tunnels,
                                        })
                                    );
                                } else {
                                    println!("Enrollment {id} is {state}");
                                    if connector_running {
                                        println!("\n{}", format_tunnels(&tunnels));
                                    }
                                }
                            }
                            Err(error) => {
                                emit_error(parsed.json, error);
                                return ExitCode::from(69);
                            }
                        }
                    }
                    Intent::StopAll => {
                        let Ok(config) =
                            carrothole::config::ConnectorConfig::from_lookup_or_default(|k| {
                                std::env::var(k).ok()
                            })
                        else {
                            emit_error(
                                parsed.json,
                                "connector unavailable without CARROTHOLE_STATE_DIR",
                            );
                            return ExitCode::from(69);
                        };
                        let tunnels = match carrothole::client::list_tunnels(&config).await {
                            Ok(list) => list,
                            Err(error) => {
                                emit_error(parsed.json, error);
                                return ExitCode::from(69);
                            }
                        };
                        if tunnels.is_empty() {
                            if parsed.json {
                                println!("{}", json!({"ok": true, "stopped": []}));
                            } else {
                                println!("No active tunnels.");
                            }
                        } else {
                            let mut stopped = Vec::with_capacity(tunnels.len());
                            let mut errors = Vec::new();
                            for tunnel in tunnels {
                                let stop_intent = Intent::Stop {
                                    target: carrothole::cli::RouteTarget::Request(
                                        tunnel.request_id.clone(),
                                    ),
                                };
                                match carrothole::client::submit_structured(&config, stop_intent)
                                    .await
                                {
                                    Ok(outcome) => {
                                        if !outcome.ok {
                                            errors.push(outcome.message.clone());
                                        }
                                        if !parsed.json {
                                            println!("{}", outcome.message);
                                        }
                                        stopped.push(outcome);
                                    }
                                    Err(err) => {
                                        let msg = format!(
                                            "#{} ({}): {err}",
                                            tunnel.number, tunnel.request_id
                                        );
                                        if !parsed.json {
                                            eprintln!("carrothole: {msg}");
                                        }
                                        errors.push(msg);
                                    }
                                }
                            }
                            let all_ok = errors.is_empty();
                            if parsed.json {
                                println!(
                                    "{}",
                                    json!({
                                        "ok": all_ok,
                                        "stopped": stopped,
                                        "errors": errors,
                                    })
                                );
                            }
                            if !all_ok {
                                return ExitCode::from(69);
                            }
                        }
                    }
                    intent => {
                        let result =
                            match carrothole::config::ConnectorConfig::from_lookup_or_default(|k| {
                                std::env::var(k).ok()
                            }) {
                                Ok(config) if parsed.wait => {
                                    carrothole::client::submit_and_wait(
                                        &config,
                                        intent,
                                        WAIT_TIMEOUT,
                                    )
                                    .await
                                }
                                Ok(config) => {
                                    carrothole::client::submit_structured(&config, intent).await
                                }
                                Err(_) => Err("connector unavailable without CARROTHOLE_STATE_DIR"),
                            };
                        match result {
                            Ok(outcome) => {
                                if parsed.json {
                                    println!(
                                        "{}",
                                        serde_json::to_string(&outcome)
                                            .unwrap_or_else(|_| "{\"ok\":false}".to_owned())
                                    );
                                } else {
                                    println!("{}", outcome.message);
                                }
                                if !outcome.ok {
                                    return ExitCode::from(69);
                                }
                            }
                            Err(error) => {
                                emit_error(parsed.json, error);
                                return ExitCode::from(69);
                            }
                        }
                    }
                },
            }
        }
    }
    ExitCode::SUCCESS
}

fn confirm_host(origin: &str, fingerprint: &str) -> bool {
    use std::io::IsTerminal;
    eprintln!("Management origin {origin}\nHost fingerprint {fingerprint}");
    eprintln!("Verify independently and type yes to pair.");
    let mut line = String::new();
    std::io::stdin().is_terminal()
        && std::io::stdin().read_line(&mut line).is_ok()
        && line.trim() == "yes"
}
