#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::process::Command;

#[test]
fn instructions_explain_safe_setup_runtime_and_route_states() {
    let output = Command::new(env!("CARGO_BIN_EXE_carrothole"))
        .arg("instructions")
        .output()
        .expect("run carrothole help");
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).expect("help is UTF-8");

    for required in [
        "private absolute directory",
        "Verify the displayed host fingerprint independently",
        "enrollment phrase",
        "grant scopes in one dashboard step",
        "carrothole http 3000 --name api",
        "exact host grants",
        "--public-port",
        "provisioning",
        "Approval is not proof of forwarding",
        "foreground connector session",
        "No command prints a private key",
        "one-time authorization signature",
        "docs/development.md",
    ] {
        assert!(help.contains(required), "help is missing {required:?}");
    }
}

#[test]
fn short_help_is_identical_and_does_not_read_state() {
    let long = Command::new(env!("CARGO_BIN_EXE_carrothole"))
        .arg("--help")
        .env_remove("CARROTHOLE_STATE_DIR")
        .output()
        .expect("run long help");
    let short = Command::new(env!("CARGO_BIN_EXE_carrothole"))
        .arg("-h")
        .env_remove("CARROTHOLE_STATE_DIR")
        .output()
        .expect("run short help");

    assert!(long.status.success());
    assert!(short.status.success());
    assert!(String::from_utf8_lossy(&long.stdout).contains("carrothole instructions"));
    assert_eq!(long.stdout, short.stdout);
    assert!(long.stderr.is_empty());
}

#[test]
fn instructions_are_offline_and_do_not_echo_environment_credentials() {
    let output = Command::new(env!("CARGO_BIN_EXE_carrothole"))
        .arg("instructions")
        .env("CARROTHOLE_STATE_DIR", "/secret/state-path")
        .env("CARROTHOLE_OWNER_PUBLIC_KEY", "secret-owner-key")
        .output()
        .expect("run offline instructions");
    assert!(output.status.success());
    let instructions = String::from_utf8(output.stdout).expect("instructions are UTF-8");
    assert!(instructions.contains("Safe setup"));
    assert!(instructions.contains("grant scopes in one dashboard step"));
    assert!(!instructions.contains("/secret/state-path"));
    assert!(!instructions.contains("secret-owner-key"));
    assert!(output.stderr.is_empty());
}
