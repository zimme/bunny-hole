use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bunny-hole"))
        .env_remove("BUNNY_HOLE_STATE_DIR")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn help_explains_local_and_granted_public_ports() {
    let result = run(&["--help"]);
    assert!(result.status.success());
    let help = String::from_utf8(result.stdout).unwrap();
    assert!(help.contains("tcp <local-port> [--public-port <port>]"));
    assert!(help.contains("Publishing and session management are unavailable"));
}

#[test]
fn invalid_arguments_are_not_echoed_and_valid_intents_never_claim_success() {
    for args in [
        &["login", "https://sensitive@example.test"][..],
        &["tcp", "8080", "--public-port", "65536"],
        &["--version", "sensitive"],
        &["udp", "0"],
    ] {
        let result = run(args);
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(
            !String::from_utf8(result.stderr)
                .unwrap()
                .contains("sensitive")
        );
    }
    for args in [
        &["tcp", "5432", "--public-port", "15432"][..],
        &["http", "3000", "--name", "api"],
        &["udp", "5300"],
        &["status"],
    ] {
        let result = run(args);
        assert_eq!(result.status.code(), Some(69));
        assert!(result.stdout.is_empty());
        assert!(
            String::from_utf8(result.stderr)
                .unwrap()
                .contains("unavailable")
        );
    }
}

#[test]
fn login_requires_private_state_before_contacting_the_host() {
    let output = run(&["login", "example.test"]);
    assert_eq!(output.status.code(), Some(78));
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("BUNNY_HOLE_STATE_DIR")
    );
}

#[test]
fn connector_refuses_missing_state_without_echoing_certificate_path() {
    let output = run(&["connector", "--trust-cert", "/synthetic-sensitive-path"]);
    assert_eq!(output.status.code(), Some(78));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("sensitive"));
}
