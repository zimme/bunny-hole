use std::collections::HashMap;

use bunny_hole::config::*;

fn host_env() -> HashMap<&'static str, &'static str> {
    HashMap::from([
        (DOMAIN, "example.com"),
        (STATE_DIR, "/var/lib/bunny-hole"),
        (MANAGEMENT_LISTEN, "127.0.0.1:8443"),
        (APPLICATION_LISTEN, "127.0.0.1:8444"),
    ])
}

fn host(env: &HashMap<&'static str, &'static str>) -> Result<HostConfig, ConfigError> {
    HostConfig::from_lookup(|k| env.get(k).map(|v| v.to_string()))
}

#[test]
fn complete_host_configuration_is_accepted() {
    let config = host(&host_env()).unwrap();
    assert_eq!(config.management_host(), "bunny-hole.example.com");
}

#[test]
fn every_missing_or_blank_required_host_setting_is_rejected() {
    for key in HostConfig::KEYS {
        let mut env = host_env();
        env.remove(key);
        assert_eq!(host(&env), Err(ConfigError::Missing(key)));
        env.insert(key, "  ");
        assert_eq!(host(&env), Err(ConfigError::Missing(key)));
    }
}

#[test]
fn invalid_host_values_are_rejected_without_echoing_them() {
    for bad in [
        "example",
        "Example.com",
        "-a.example.com",
        "a..com",
        "example.com.",
        "127.0.0.1",
        "1.2.3.4",
        "ex ample.com",
    ] {
        let mut env = host_env();
        env.insert(DOMAIN, bad);
        let error = host(&env).unwrap_err();
        assert_eq!(
            error,
            ConfigError::Invalid(DOMAIN, Invalid::NotDomain),
            "{bad}"
        );
        assert!(!error.to_string().contains(bad) || bad.is_empty());
    }
    let mut env = host_env();
    env.insert(STATE_DIR, "relative/state");
    assert!(matches!(
        host(&env),
        Err(ConfigError::Invalid(STATE_DIR, Invalid::NotAbsolutePath))
    ));
    let mut env = host_env();
    env.insert(MANAGEMENT_LISTEN, "localhost:8443");
    assert!(matches!(
        host(&env),
        Err(ConfigError::Invalid(
            MANAGEMENT_LISTEN,
            Invalid::NotSocketAddress
        ))
    ));
}

#[test]
fn management_and_application_listeners_must_differ() {
    let mut env = host_env();
    env.insert(APPLICATION_LISTEN, "127.0.0.1:8443");
    assert_eq!(
        host(&env),
        Err(ConfigError::Invalid(
            APPLICATION_LISTEN,
            Invalid::SameListener
        ))
    );
}

#[test]
fn connector_requires_state_and_defaults_only_the_socket() {
    let missing = ConnectorConfig::from_lookup(|_| None);
    assert_eq!(missing, Err(ConfigError::Missing(STATE_DIR)));
    let config =
        ConnectorConfig::from_lookup(|k| (k == STATE_DIR).then(|| "/home/u/.bh".into())).unwrap();
    assert_eq!(
        config.control_socket.to_str(),
        Some("/home/u/.bh/control.sock")
    );
    let relative = ConnectorConfig::from_lookup(|k| match k {
        STATE_DIR => Some("/s".into()),
        CONTROL_SOCKET => Some("sock".into()),
        _ => None,
    });
    assert_eq!(
        relative,
        Err(ConfigError::Invalid(
            CONTROL_SOCKET,
            Invalid::NotAbsolutePath
        ))
    );
}

#[test]
fn unknown_prefixed_settings_are_rejected_but_foreign_names_are_ignored() {
    assert_eq!(
        reject_unknown(["BUNNY_HOLE_DOMIAN", "PATH"], &HostConfig::KEYS),
        Err(ConfigError::Unknown("BUNNY_HOLE_DOMIAN".into()))
    );
    assert_eq!(reject_unknown(["PATH", DOMAIN], &HostConfig::KEYS), Ok(()));
}
