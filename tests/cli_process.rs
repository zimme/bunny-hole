use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bunny-hole"))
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
    assert!(help.contains("Pairing and publishing are unavailable"));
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
        &["login", "example.test"],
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
