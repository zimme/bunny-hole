//! CLI entry point. Device enrollment and command dispatch.
use carrothole::cli::{Intent, parse_command};
use serde_json::json;
use std::{process::ExitCode, time::Duration};

const WAIT_TIMEOUT: Duration = Duration::from_secs(300);

const HELP: &str = "Carrothole

First-time owner setup:
  carrothole owner-init [--json]              Create offline owner identity
  carrothole owner-passkey                    Sign a first-passkey challenge

Connect this device:
  carrothole login <domain-or-url> [--label <name>] [--json]
                                              Pair this device with a host
  carrothole connector [--wss|--quic]         Keep the tunnel connection open
  carrothole connector --trust-cert <path>    Connect using a pinned DER cert

Expose local services (run while connector is open):
  carrothole http <local-port> [--name <label>] [--persistent] [--wait] [--json]
  carrothole tcp <local-port> [--public-port <port>] [--persistent] [--wait] [--json]
  carrothole udp <local-port> [--public-port <port>] [--persistent] [--wait] [--json]

Manage tunnels:
  carrothole list [--json]                    List active tunnels (with numbers)
  carrothole status [number|request-id] [--json]
                                              Check device or tunnel status
  carrothole start <number|request-id> [--wait] [--json]
  carrothole stop <number|request-id|--all> [--json]
  carrothole instructions [--json]              Show setup and safety summary

State defaults to ~/.config/carrothole (or $XDG_CONFIG_HOME/carrothole on Unix,
%APPDATA%\\carrothole on Windows). Set CARROTHOLE_STATE_DIR to override.
Approval does not mean forwarding is live.
Use --wait to block until DNS/HTTPS publishing completes.
Use --json for machine-readable output (recommended for AI agents and scripts).";

const INSTRUCTIONS: &str = "Safe setup
  State defaults to a private absolute directory (~/.config/carrothole or $XDG_CONFIG_HOME/carrothole
  on Unix; %APPDATA%\\carrothole on Windows). Set CARROTHOLE_STATE_DIR to override.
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

fn load_config(json_mode: bool, err_msg: &str) -> Result<carrothole::config::ConnectorConfig, ()> {
    carrothole::config::ConnectorConfig::from_lookup_or_default(|k| std::env::var(k).ok()).map_err(
        |_| {
            emit_error(json_mode, err_msg);
        },
    )
}

fn format_tunnels(tunnels: &[carrothole::client::TunnelSummary]) -> String {
    if tunnels.is_empty() {
        return "No active tunnels.".to_owned();
    }
    let (num_w, state_w, pub_w, local_w) =
        tunnels.iter().fold((1, 5, 6, 5), |(nw, sw, pw, lw), t| {
            (
                nw.max(t.number.to_string().len()),
                sw.max(t.state.len()),
                pw.max(t.binding.len()),
                lw.max(t.local.len()),
            )
        });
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
        ["--initial-setup", rest @ ..] => {
            if !carrothole::deploy::run_initial_setup(rest) {
                return ExitCode::FAILURE;
            }
        }
        ["--validate", rest @ ..] => {
            if !carrothole::deploy::run_validate(rest) {
                return ExitCode::FAILURE;
            }
        }
        ["--deploy", rest @ ..] => {
            if !carrothole::deploy::run_deploy(rest) {
                return ExitCode::FAILURE;
            }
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
            let Ok(config) = load_config(
                false,
                "connector requires a private absolute CARROTHOLE_STATE_DIR",
            ) else {
                return ExitCode::from(78);
            };
            let ready = |transport: carrothole::identity::descriptor::Transport| {
                let mode = match transport {
                    carrothole::identity::descriptor::Transport::Wss => "WSS",
                    carrothole::identity::descriptor::Transport::Quic => "QUIC",
                };
                println!(
                    "Connector connected ({mode}). Keep this terminal open while using tunnels.\nIn another terminal, expose a local service (for example: carrothole http 3000) or run: carrothole list"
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
            let Ok(config) = load_config(json_mode, "set a private absolute CARROTHOLE_STATE_DIR")
            else {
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
            use std::io::{BufRead, IsTerminal, Read, Write};
            let Ok(config) = load_config(false, "set a private absolute CARROTHOLE_STATE_DIR")
            else {
                return ExitCode::from(78);
            };
            let input = std::io::stdin();
            if !input.is_terminal() || !std::io::stdout().is_terminal() {
                eprintln!("carrothole: passkey authorization requires a private terminal");
                return ExitCode::from(78);
            }
            eprintln!(
                "Step 1 of 3: Copy the challenge JSON from your browser, paste it below, and press Enter:"
            );
            eprint!("> ");
            let _ = std::io::stderr().flush();
            let mut line = String::new();
            if input.lock().take(2049).read_line(&mut line).is_err() {
                return ExitCode::FAILURE;
            }
            let result = bootstrap::authorize(&config.state_dir, line.trim(), |fingerprint| {
                eprintln!();
                eprintln!("Step 2 of 3: Verify host fingerprint");
                eprintln!("  Host fingerprint: {fingerprint}");
                eprintln!(
                    "  Confirm this matches your Carrothole host, then type yes and press Enter:"
                );
                eprint!("> ");
                let _ = std::io::stderr().flush();
                let mut answer = String::new();
                input.read_line(&mut answer).is_ok() && answer.trim() == "yes"
            });
            match result {
                Ok(value) => {
                    eprintln!();
                    eprintln!(
                        "Step 3 of 3: Copy the single-use signature below (all 7,143 characters) and paste it into the browser."
                    );
                    eprintln!(
                        "Tip: triple-click the signature line below to select all characters cleanly."
                    );
                    eprintln!();
                    eprintln!("--- BEGIN SIGNATURE (do not copy this line) ---");
                    println!("{value}");
                    eprintln!("--- END SIGNATURE (do not copy this line) ---");
                    eprintln!();
                    eprintln!(
                        "Next: Paste the signature into the browser form and click \"Register passkey\"."
                    );
                }
                Err(error) => {
                    eprintln!("carrothole: {error}");
                    if error.contains("challenge") {
                        eprintln!(
                            "Hint: click \"Copy challenge\" in the browser, paste the entire JSON on one line, and make sure the 5-minute challenge has not expired."
                        );
                    }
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
                        let Ok(config) = load_config(
                            parsed.json,
                            "login requires a private absolute CARROTHOLE_STATE_DIR",
                        ) else {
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
                                let dashboard_url = discovery
                                    .primary_url()
                                    .trim_end_matches("/.well-known/carrothole")
                                    .trim_end_matches('/');
                                println!("Device paired and waiting for approval.");
                                println!("  Device:              {device_label} ({id})");
                                println!("  Verification phrase: {phrase}");
                                println!();
                                println!("Next steps:");
                                println!("  1. Open {dashboard_url} in your browser.");
                                println!(
                                    "  2. Under Devices, click Review on \"{device_label}\" and confirm the phrase matches:"
                                );
                                println!("     {phrase}");
                                println!("  3. Approve the device with your passkey.");
                                println!(
                                    "  4. Start the connector in one terminal:   carrothole connector"
                                );
                                println!(
                                    "  5. Expose a local service in another:     carrothole http 3000"
                                );
                            }
                            Err(error) => {
                                emit_error(parsed.json, error);
                                return ExitCode::from(69);
                            }
                        }
                    }
                    Intent::List => {
                        let Ok(config) = load_config(
                            parsed.json,
                            "connector unavailable without CARROTHOLE_STATE_DIR",
                        ) else {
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
                        let Ok(config) = load_config(
                            parsed.json,
                            "enrollment status unavailable without CARROTHOLE_STATE_DIR",
                        ) else {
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
                                    println!("Device status: {state} ({id})");
                                    if state == "pending" {
                                        println!(
                                            "Next: Open your Carrothole dashboard, click Review on this device, and approve it with your passkey."
                                        );
                                    } else if connector_running {
                                        println!("Connector: running");
                                        println!("\n{}", format_tunnels(&tunnels));
                                    } else if state == "active" {
                                        println!(
                                            "Connector: not running (start it in another terminal with: carrothole connector)"
                                        );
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
                        let Ok(config) = load_config(
                            parsed.json,
                            "connector unavailable without CARROTHOLE_STATE_DIR",
                        ) else {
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
    use std::io::{IsTerminal, Write};
    eprintln!("Connecting to:    {origin}");
    eprintln!("Host fingerprint: {fingerprint}");
    eprintln!();
    eprintln!("Confirm this fingerprint matches your host, then type yes and press Enter:");
    eprint!("> ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin().is_terminal()
        && std::io::stdin().read_line(&mut line).is_ok()
        && line.trim() == "yes"
}
