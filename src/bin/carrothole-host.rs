use carrothole::config::{HostConfig, reject_unknown};
use std::process::ExitCode;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("carrothole-host {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let names: Vec<String> = std::env::vars_os()
        .filter_map(|(k, _)| k.into_string().ok())
        .collect();
    let result = reject_unknown(names.iter().map(String::as_str), &HostConfig::KEYS)
        .and_then(|()| HostConfig::from_lookup(|k| std::env::var(k).ok()));
    match result {
        Ok(config) => {
            if carrothole::api::server::run(config).await.is_err() {
                eprintln!("carrothole-host: listener or persistent state unavailable");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("carrothole-host: {error}");
            ExitCode::from(78)
        }
    }
}
