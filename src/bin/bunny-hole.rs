//! CLI entry point. Device enrollment and command dispatch.
use bunny_hole::cli::{Intent, parse};
use std::process::ExitCode;

const HELP: &str = "Bunny Hole — Rust development build

Usage
  bunny-hole login <domain-or-https-url>
  bunny-hole connector --trust-cert <absolute-public-der-path>
  bunny-hole owner-init
  bunny-hole owner-passkey
  bunny-hole http <local-port> [--name <label>] [--persistent]
  bunny-hole tcp <local-port> [--public-port <port>] [--persistent]
  bunny-hole udp <local-port> [--public-port <port>] [--persistent]
  bunny-hole status
  bunny-hole stop <lease-id>

The local port selects the service on this device. A public port must be
granted by the host. Omit --public-port to request an available granted port.

Login requires BUNNY_HOLE_STATE_DIR and interactive host fingerprint confirmation.
Status reports device enrollment only. It does not indicate live tunnels.
Publishing and session management are unavailable in this build.";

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
        ["connector", "--trust-cert", path] => {
            let Ok(config) =
                bunny_hole::config::ConnectorConfig::from_lookup(|k| std::env::var(k).ok())
            else {
                eprintln!("bunny-hole: connector requires a private absolute BUNNY_HOLE_STATE_DIR");
                return ExitCode::from(78);
            };
            if let Err(error) = bunny_hole::client::connector::run(
                &config.state_dir,
                std::path::Path::new(path),
                || println!("Connector authenticated. No routes are published."),
            )
            .await
            {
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
                let operation = match intent {
                    Intent::Login { .. } | Intent::Status => unreachable!(),
                    Intent::Publish { .. } => "publishing",
                    Intent::Stop { .. } => "session management",
                };
                eprintln!("bunny-hole: {operation} is unavailable in this development build");
                return ExitCode::from(69);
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
