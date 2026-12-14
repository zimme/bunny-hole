//! CLI entry point. Device enrollment and command dispatch.
use bunny_hole::cli::{Intent, parse};
use std::process::ExitCode;

const HELP: &str = "Bunny Hole — Rust development build

Usage
  bunny-hole login <domain-or-https-url>
  bunny-hole connector
  bunny-hole connector --wss
  bunny-hole connector --trust-cert <absolute-public-der-path>
  bunny-hole owner-init
  bunny-hole owner-passkey
  bunny-hole http <local-port> [--name <label>] [--persistent]
  bunny-hole tcp <local-port> [--public-port <port>] [--persistent]
  bunny-hole udp <local-port> [--public-port <port>] [--persistent]
  bunny-hole status [request-id]
  bunny-hole start <request-id>
  bunny-hole stop <request-id>

The local port selects the service on this device. A public port must be
granted by the host. Omit --public-port to request an available granted port.

Login requires BUNNY_HOLE_STATE_DIR and interactive host fingerprint confirmation.
Status shows enrollment or one route decision. It does not indicate live tunnels.
A running connector can request and release routes. Approval does not mean forwarding is live.";

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Result<Vec<_>, _> = std::env::args_os()
        .skip(1)
        .map(|s| s.into_string())
        .collect();
    let Ok(args) = args else {
        eprintln!("bunny-hole: arguments must be valid UTF-8");
        return ExitCode::from(2);
    };
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["--version"] => println!("bunny-hole {}", env!("CARGO_PKG_VERSION")),
        ["--help" | "-h"] => println!("{HELP}"),
        ["connector"] | ["connector", "--wss"] | ["connector", "--trust-cert", _] => {
            let Ok(config) =
                bunny_hole::config::ConnectorConfig::from_lookup(|k| std::env::var(k).ok())
            else {
                eprintln!("bunny-hole: connector requires a private absolute BUNNY_HOLE_STATE_DIR");
                return ExitCode::from(78);
            };
            let ready = || println!("Connector authenticated. No routes are published.");
            let result = match args.as_slice() {
                ["connector", "--trust-cert", path] => {
                    bunny_hole::client::connector::run(&config, std::path::Path::new(path), ready)
                        .await
                }
                ["connector", "--wss"] => {
                    bunny_hole::client::connector::run_discovered_wss(&config, ready).await
                }
                _ => bunny_hole::client::connector::run_discovered(&config, ready).await,
            };
            if let Err(error) = result {
                eprintln!("bunny-hole: {error}");
                return ExitCode::from(69);
            }
        }
        [action @ ("owner-init" | "owner-passkey")] => {
            use bunny_hole::client::bootstrap;
            use std::io::{BufRead, IsTerminal, Read};
            let Ok(config) =
                bunny_hole::config::ConnectorConfig::from_lookup(|k| std::env::var(k).ok())
            else {
                eprintln!("bunny-hole: set a private absolute BUNNY_HOLE_STATE_DIR");
                return ExitCode::from(78);
            };
            let result = if *action == "owner-init" {
                bootstrap::initialize(&config.state_dir)
            } else {
                let input = std::io::stdin();
                if !input.is_terminal() || !std::io::stdout().is_terminal() {
                    eprintln!("bunny-hole: passkey authorization requires a private terminal");
                    return ExitCode::from(78);
                }
                eprintln!("Paste the first passkey challenge from the dashboard.");
                let mut line = String::new();
                if input.lock().take(2049).read_line(&mut line).is_err() {
                    return ExitCode::FAILURE;
                }
                bootstrap::authorize(&config.state_dir, &line, |fingerprint| {
                    eprintln!("Host fingerprint {fingerprint}");
                    eprintln!(
                        "Compare with a trusted host fingerprint. Type yes to authorize the first passkey."
                    );
                    let mut answer = String::new();
                    input.read_line(&mut answer).is_ok() && answer.trim() == "yes"
                })
            };
            match result {
                Ok(value) => println!("{value}"),
                Err(error) => {
                    eprintln!("bunny-hole: {error}");
                    return ExitCode::FAILURE;
                }
            }
        }
        command => match parse(command) {
            Err(error) => {
                eprintln!("bunny-hole: {error}. Run bunny-hole --help for usage.");
                return ExitCode::from(2);
            }
            Ok(Intent::Login { discovery }) => {
                let Ok(config) =
                    bunny_hole::config::ConnectorConfig::from_lookup(|k| std::env::var(k).ok())
                else {
                    eprintln!("bunny-hole: login requires a private absolute BUNNY_HOLE_STATE_DIR");
                    return ExitCode::from(78);
                };
                match bunny_hole::client::login(&discovery, &config.state_dir, confirm_host).await {
                    Ok((id, phrase)) => {
                        println!("Pending enrollment {id}");
                        println!("Compare this phrase with the owner before approval\n{phrase}");
                    }
                    Err(error) => {
                        eprintln!("bunny-hole: {error}");
                        return ExitCode::from(69);
                    }
                }
            }
            Ok(Intent::Status) => {
                let Ok(config) =
                    bunny_hole::config::ConnectorConfig::from_lookup(|k| std::env::var(k).ok())
                else {
                    eprintln!(
                        "bunny-hole: enrollment status unavailable without BUNNY_HOLE_STATE_DIR"
                    );
                    return ExitCode::from(69);
                };
                match bunny_hole::client::status(&config.state_dir).await {
                    Ok((id, state)) => println!("Enrollment {id} is {state}"),
                    Err(error) => {
                        eprintln!("bunny-hole: {error}");
                        return ExitCode::from(69);
                    }
                }
            }
            Ok(intent) => {
                let result = match bunny_hole::config::ConnectorConfig::from_lookup(|k| {
                    std::env::var(k).ok()
                }) {
                    Ok(config) => bunny_hole::client::submit(&config, intent).await,
                    Err(_) => Err("connector unavailable without BUNNY_HOLE_STATE_DIR"),
                };
                match result {
                    Ok(view) => println!("{view}"),
                    Err(error) => {
                        eprintln!("bunny-hole: {error}");
                        return ExitCode::from(69);
                    }
                }
            }
        },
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
