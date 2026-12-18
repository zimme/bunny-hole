//! CLI entry point. Device enrollment and command dispatch.
use bunny_hole::cli::{Intent, parse};
use std::process::ExitCode;

const HELP: &str = "Bunny Hole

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
  bunny-hole instructions

After pairing, run one connector, then request tunnels in another terminal.
A local port selects the service on this device. A public port requires a host grant.
Approval does not mean forwarding is live. Wait for a serving or listening response.
Run bunny-hole instructions for setup, approval and security guidance.";

const INSTRUCTIONS: &str = "Safe setup
  Set BUNNY_HOLE_STATE_DIR to a private absolute directory owned by this user.
  Keep it on persistent storage. It contains the device identity and pinned host.
  Run bunny-hole login example.com against your configured domain.
  Verify the displayed host fingerprint independently before typing yes.
  Ask the owner to compare the enrollment phrase and assign exact
  grant scopes in one dashboard step. Enrollment alone grants no routes.
  Agents must leave fingerprint confirmation, passkeys and signing to a human.
  Only the operator setting up a new host needs owner-init and owner-passkey.

Typical session
  bunny-hole status
  bunny-hole connector
  In a second terminal using the same state directory, choose a granted route.
  bunny-hole http 3000 --name api
  bunny-hole tcp 21001 --public-port 31001
  bunny-hole udp 21002 --public-port 31002
  bunny-hole stop <request-id>

Run the connector
  Start exactly one foreground connector for this enrollment and state directory.
  Keep it running while using route commands. The local control socket accepts commands
  only from this OS user. A second connector cannot take over the same state directory.
  Choose --wss for the HTTPS WebSocket transport, or --trust-cert with the host's
  independently verified public DER certificate for direct QUIC.

Requesting routes
  The port after http/tcp/udp is the destination port on this device (loopback by
  default). It grants no public access. HTTP names and TCP/UDP protocol plus public
  ports require exact host grants. TCP/UDP --public-port asks for that exact port; omit
  it only when the host policy explicitly allows allocation from granted ports.
  --persistent requests a persistent reservation; it does not bypass approval or grants.
  Host provisioning must map the protocol and public port and, for HTTP, provision the
  exact hostname, DNS and TLS before a route can serve. Bunny Hole does not do this
  provisioning from these CLI commands.

Decisions and forwarding
  A request may be pending owner approval, denied, provisioning, or ready. Use
  status <request-id> to inspect that request; plain status reports enrollment only.
  Approval is not proof of forwarding. Use start <request-id> after approval, then wait
  for an explicit serving/listening result before connecting. stop <request-id> releases
  the route. Temporary route state belongs to the foreground connector session; a
  connector restart loses pending temporary start context, so check status before retrying.

No command prints a private key. owner-init prints a public key; owner-passkey prints a
one-time authorization signature. Treat that signature as secret and use it only in the
matching dashboard ceremony. Treat enrollment phrases and host fingerprints as pairing
information; do not put them in logs or tickets.
See docs/development.md for official
runtime, transport and host provisioning procedures.";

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
        ["instructions"] => println!("{INSTRUCTIONS}"),
        ["connector"] | ["connector", "--wss"] | ["connector", "--trust-cert", _] => {
            let Ok(config) =
                bunny_hole::config::ConnectorConfig::from_lookup(|k| std::env::var(k).ok())
            else {
                eprintln!("bunny-hole: connector requires a private absolute BUNNY_HOLE_STATE_DIR");
                return ExitCode::from(78);
            };
            let ready = || {
                println!(
                    "Connector authenticated. Check individual routes with bunny-hole status <request-id>."
                )
            };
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
