//! `bunny-hole-host` executable. Delivery skeleton: validates configuration
//! and refuses to start without it. Serving lands with A07/R07.

use bunny_hole::config::{HostConfig, reject_unknown};

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("bunny-hole-host {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let names: Vec<String> = std::env::vars_os()
        .filter_map(|(k, _)| k.into_string().ok())
        .collect();
    let result = reject_unknown(names.iter().map(String::as_str), &HostConfig::KEYS)
        .and_then(|()| HostConfig::from_lookup(|k| std::env::var(k).ok()));
    match result {
        Ok(_) => {
            eprintln!("bunny-hole-host: configuration valid; serving is not implemented");
            std::process::exit(2);
        }
        Err(error) => {
            eprintln!("bunny-hole-host: {error}");
            std::process::exit(78);
        }
    }
}
