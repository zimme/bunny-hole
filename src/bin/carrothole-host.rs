use carrothole::config::{HostConfig, reject_unknown};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("carrothole-host {}", env!("CARGO_PKG_VERSION"));
        return;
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
                std::process::exit(1);
            }
        }
        Err(error) => {
            eprintln!("carrothole-host: {error}");
            std::process::exit(78);
        }
    }
}
