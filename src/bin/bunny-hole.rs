//! CLI entry point. Runtime dispatch is pending C02–C04.
use bunny_hole::cli::{Intent, parse};
use std::process::ExitCode;

const HELP: &str = "Bunny Hole — Rust development build

Usage
  bunny-hole login <domain-or-https-url>
  bunny-hole http <local-port> [--name <label>] [--persistent]
  bunny-hole tcp <local-port> [--public-port <port>] [--persistent]
  bunny-hole udp <local-port> [--public-port <port>] [--persistent]
  bunny-hole status
  bunny-hole stop <lease-id>

The local port selects the service on this device. A public port must be
granted by the host. Omit --public-port to request an available granted port.

This build validates command syntax only. Pairing and publishing are unavailable.";

fn main() -> ExitCode {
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
        command => match parse(command) {
            Err(error) => {
                eprintln!("bunny-hole: {error}. Run bunny-hole --help for usage.");
                return ExitCode::from(2);
            }
            Ok(intent) => {
                let operation = match intent {
                    Intent::Login { .. } => "pairing",
                    Intent::Publish { .. } => "publishing",
                    Intent::Status | Intent::Stop { .. } => "session management",
                };
                eprintln!("bunny-hole: {operation} is unavailable in this development build");
                return ExitCode::from(69);
            }
        },
    }
    ExitCode::SUCCESS
}
