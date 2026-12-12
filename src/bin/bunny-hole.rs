//! `bunny-hole` command-line executable. Delivery skeleton only: command
//! behavior lands with C03/C04.

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("--version") => println!("bunny-hole {}", env!("CARGO_PKG_VERSION")),
        _ => {
            eprintln!("bunny-hole: not implemented");
            std::process::exit(2);
        }
    }
}
