//! Typed process configuration. Values arrive through a caller-supplied lookup
//! so this module has no environment, filesystem, network or clock effects.
//!
//! Required settings are never defaulted. Errors name the setting but never
//! echo its value. Deployment context (CI, development) does not change
//! behavior here.

use std::collections::BTreeSet;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;

use crate::identity::{OwnerKeyCommitment, descriptor::is_canonical_origin};

pub const API_KEY: &str = "CARROTHOLE_PROVISION_API_KEY";
pub const API_KEY_FILE: &str = "CARROTHOLE_PROVISION_API_KEY_FILE";
pub const DNS_ZONE_ID: &str = "CARROTHOLE_PROVISION_DNS_ZONE_ID";
pub const PULL_ZONE_ID: &str = "CARROTHOLE_PROVISION_PULL_ZONE_ID";
pub const DNS_TARGET: &str = "CARROTHOLE_PROVISION_DNS_TARGET";
pub const TRUSTED_HTTP_ZONE: &str = "CARROTHOLE_TRUSTED_HTTP_ZONE";
pub const PROVISION_PUBLIC_KEY: &str = "CARROTHOLE_PROVISION_PUBLIC_KEY";
pub const DOMAIN: &str = "CARROTHOLE_DOMAIN";
pub const STATE_DIR: &str = "CARROTHOLE_STATE_DIR";
pub const MANAGEMENT_LISTEN: &str = "CARROTHOLE_MANAGEMENT_LISTEN";
pub const APPLICATION_LISTEN: &str = "CARROTHOLE_APPLICATION_LISTEN";
pub const CONTROL_SOCKET: &str = "CARROTHOLE_CONTROL_SOCKET";
/// SHA-256 commitment to the hybrid offline owner key as 64 lowercase hex digits.
/// The private key stays offline in a human-operated client (A03).
pub const OWNER_PUBLIC_KEY: &str = "CARROTHOLE_OWNER_PUBLIC_KEY";
pub const PUBLIC_TCP_PORTS: &str = "CARROTHOLE_PUBLIC_TCP_PORTS";
pub const PUBLIC_UDP_PORTS: &str = "CARROTHOLE_PUBLIC_UDP_PORTS";
pub const UDP_LOOPBACK: &str = "CARROTHOLE_UDP_LOOPBACK";
pub const TCP_LOOPBACK: &str = "CARROTHOLE_TCP_LOOPBACK";
pub const WEBSOCKET_HOSTS: &str = "CARROTHOLE_WEBSOCKET_HOSTS";
pub const PUBLIC_HTTP: &str = "CARROTHOLE_PUBLIC_HTTP";
pub const QUIC_LISTEN: &str = "CARROTHOLE_QUIC_LISTEN";
pub const QUIC_CERT_DER: &str = "CARROTHOLE_QUIC_CERT_DER";
pub const QUIC_KEY_DER: &str = "CARROTHOLE_QUIC_KEY_DER";
pub const QUIC_AUTHORITY: &str = "CARROTHOLE_QUIC_AUTHORITY";
pub const QUIC_EPHEMERAL: &str = "CARROTHOLE_QUIC_EPHEMERAL";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Invalid {
    Empty,
    NotAbsolutePath,
    NotSocketAddress,
    NotDomain,
    SameListener,
    NotPublicKey,
    IncompleteQuic,
    NotBoolean,
    InvalidPorts,
    NotAuthority,
    ConflictingQuicCredentials,
    InvalidPublication,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConfigError {
    Missing(&'static str),
    Invalid(&'static str, Invalid),
    Unknown(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(key) => write!(f, "{key} is required"),
            Self::Invalid(key, why) => write!(f, "{key} is invalid: {why:?}"),
            Self::Unknown(key) => write!(f, "unknown setting {key}"),
        }
    }
}

impl std::error::Error for ConfigError {}

#[derive(Clone, Eq, PartialEq)]
pub struct IntegratedConfig {
    pub(crate) key: Option<zeroize::Zeroizing<String>>,
    pub(crate) key_file: Option<PathBuf>,
    pub(crate) dns_zone_id: u64,
    pub(crate) config: crate::provision::WorkerConfig,
}

impl fmt::Debug for IntegratedConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IntegratedConfig([redacted])")
    }
}

impl IntegratedConfig {
    fn parse(
        get: &impl Fn(&str) -> Option<String>,
        domain: &str,
        zone: Option<&str>,
        isolated: bool,
    ) -> Result<Option<Self>, ConfigError> {
        let key = optional(get, API_KEY)?.map(zeroize::Zeroizing::new);
        let file = optional(get, API_KEY_FILE)?;
        let dns = optional(get, DNS_ZONE_ID)?;
        let pull = optional(get, PULL_ZONE_ID)?;
        let target = optional(get, DNS_TARGET)?;
        if key.is_none() && file.is_none() && dns.is_none() && pull.is_none() && target.is_none() {
            return Ok(None);
        }
        let invalid = |name| ConfigError::Invalid(name, Invalid::InvalidPublication);
        if isolated || zone != Some(domain) {
            return Err(invalid(TRUSTED_HTTP_ZONE));
        }
        if key.is_some() == file.is_some()
            || key
                .as_ref()
                .is_some_and(|s| s.len() > 512 || !s.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err(invalid(API_KEY));
        }
        let key_file = file.map(|s| absolute(API_KEY_FILE, &s)).transpose()?;
        let id = |name, s: Option<String>| {
            let value = s.ok_or(ConfigError::Missing(name))?;
            value
                .parse::<u64>()
                .ok()
                .filter(|n| *n > 0 && *n <= i64::MAX as u64 && n.to_string() == value)
                .ok_or_else(|| invalid(name))
        };
        let dns_zone_id = id(DNS_ZONE_ID, dns)?;
        let application_pull_zone_id = id(PULL_ZONE_ID, pull)?.to_string();
        let dns_target = target.ok_or(ConfigError::Missing(DNS_TARGET))?;
        if !valid_domain(&dns_target)
            || !matches!(
                dns_target.split_once('.'),
                Some((_, "b-cdn.net" | "bunny.run"))
            )
        {
            return Err(invalid(DNS_TARGET));
        }
        let config = crate::provision::WorkerConfig {
            integrated: true,
            zone_domain: domain.into(),
            management_hostname: format!("carrothole.{domain}"),
            application_pull_zone_id,
            dns_target,
        };
        config
            .validate_hostname(&format!("a.{domain}"))
            .map_err(|_| invalid(TRUSTED_HTTP_ZONE))?;
        Ok(Some(Self {
            key,
            key_file,
            dns_zone_id,
            config,
        }))
    }
}

/// Host settings. One region, one host instance: there is no replica setting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostConfig {
    /// Owner domain such as `example.com`; the apex stays free.
    pub domain: String,
    pub trusted_http_zone: Option<String>,
    pub integrated: Option<IntegratedConfig>,
    pub provision_public_key: Option<OwnerKeyCommitment>,
    pub state_dir: PathBuf,
    /// Dashboard, API and connector upgrade listener.
    pub management_listen: SocketAddr,
    /// Separate listener for exact application hostnames.
    pub application_listen: SocketAddr,
    /// Explicit operator opt-in for approved routes on a non-loopback HTTP listener.
    pub public_http: bool,
    pub websocket_hosts: BTreeSet<String>,
    /// Offline owner key commitment that authorizes recovery and owner commands.
    pub owner_public_key: OwnerKeyCommitment,
    /// Direct QUIC endpoint. Disabled unless a complete credential mode is supplied.
    pub quic: Option<QuicHostConfig>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum PortExposure {
    #[default]
    Disabled,
    Loopback,
    Public(BTreeSet<u16>),
}

impl PortExposure {
    fn parse(
        key: &'static str,
        value: Option<String>,
        loopback: bool,
        reserved: [u16; 3],
    ) -> Result<Self, ConfigError> {
        let Some(value) = value else {
            return Ok(if loopback {
                Self::Loopback
            } else {
                Self::Disabled
            });
        };
        let invalid = ConfigError::Invalid(key, Invalid::InvalidPorts);
        let mut ports = BTreeSet::new();
        for token in value.split(',') {
            let port = token.parse::<u16>().map_err(|_| invalid.clone())?;
            if loopback
                || port < 1024
                || token != port.to_string()
                || reserved.contains(&port)
                || !ports.insert(port)
            {
                return Err(invalid);
            }
        }
        Ok(Self::Public(ports))
    }

    pub fn enabled(&self) -> bool {
        !matches!(self, Self::Disabled)
    }

    pub fn address(&self, port: u16) -> Option<std::net::Ipv4Addr> {
        use std::net::Ipv4Addr;
        match self {
            Self::Loopback => Some(Ipv4Addr::LOCALHOST),
            Self::Public(ports) if ports.contains(&port) => Some(Ipv4Addr::UNSPECIFIED),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuicHostConfig {
    pub tcp: PortExposure,
    pub udp: PortExposure,
    pub listen: SocketAddr,
    pub credentials: QuicCredentials,
    pub authority: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QuicCredentials {
    Files {
        certificate_der: PathBuf,
        private_key_der: PathBuf,
    },
    Ephemeral,
}

impl HostConfig {
    pub const REQUIRED_KEYS: [&'static str; 5] = [
        DOMAIN,
        STATE_DIR,
        MANAGEMENT_LISTEN,
        APPLICATION_LISTEN,
        OWNER_PUBLIC_KEY,
    ];
    pub const KEYS: [&'static str; 23] = [
        API_KEY,
        API_KEY_FILE,
        DNS_ZONE_ID,
        PULL_ZONE_ID,
        DNS_TARGET,
        TRUSTED_HTTP_ZONE,
        PROVISION_PUBLIC_KEY,
        DOMAIN,
        STATE_DIR,
        MANAGEMENT_LISTEN,
        APPLICATION_LISTEN,
        OWNER_PUBLIC_KEY,
        QUIC_LISTEN,
        QUIC_CERT_DER,
        QUIC_KEY_DER,
        QUIC_AUTHORITY,
        TCP_LOOPBACK,
        UDP_LOOPBACK,
        PUBLIC_TCP_PORTS,
        PUBLIC_UDP_PORTS,
        QUIC_EPHEMERAL,
        PUBLIC_HTTP,
        WEBSOCKET_HOSTS,
    ];

    pub fn application_enabled(&self) -> bool {
        self.application_listen.ip().is_loopback() || self.public_http
    }

    pub fn management_host(&self) -> String {
        format!("carrothole.{}", self.domain)
    }

    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let domain = required(&get, DOMAIN)?;
        if !valid_domain(&domain) {
            return Err(ConfigError::Invalid(DOMAIN, Invalid::NotDomain));
        }
        let state_dir = absolute(STATE_DIR, &required(&get, STATE_DIR)?)?;
        let management_listen = socket(MANAGEMENT_LISTEN, &get)?;
        let application_listen = socket(APPLICATION_LISTEN, &get)?;
        if management_listen == application_listen {
            return Err(ConfigError::Invalid(
                APPLICATION_LISTEN,
                Invalid::SameListener,
            ));
        }
        let owner_public_key = public_key(OWNER_PUBLIC_KEY, &required(&get, OWNER_PUBLIC_KEY)?)?;
        let trusted_http_zone = optional(&get, TRUSTED_HTTP_ZONE)?;
        if let Some(zone) = &trusted_http_zone
            && (!valid_domain(zone)
                || zone.len() > 251
                || (zone != &domain
                    && zone
                        .strip_suffix(&format!(".{domain}"))
                        .is_none_or(|label| {
                            label.contains('.')
                                || matches!(label, "carrothole" | "quic" | "www" | "mail")
                        })))
        {
            return Err(ConfigError::Invalid(TRUSTED_HTTP_ZONE, Invalid::NotDomain));
        }
        let provision_public_key = optional(&get, PROVISION_PUBLIC_KEY)?
            .map(|value| public_key(PROVISION_PUBLIC_KEY, &value))
            .transpose()?;
        if provision_public_key.is_some()
            && (trusted_http_zone
                .as_ref()
                .is_none_or(|zone| zone == &domain)
                || provision_public_key == Some(owner_public_key))
        {
            return Err(ConfigError::Invalid(
                PROVISION_PUBLIC_KEY,
                Invalid::NotPublicKey,
            ));
        }
        let mut websocket_hosts = BTreeSet::new();
        if let Some(value) = optional(&get, WEBSOCKET_HOSTS)? {
            for name in value.split(',') {
                if !valid_domain(name)
                    || name == format!("carrothole.{domain}")
                    || websocket_hosts.len() >= 128
                    || !websocket_hosts.insert(name.to_owned())
                {
                    return Err(ConfigError::Invalid(WEBSOCKET_HOSTS, Invalid::NotDomain));
                }
            }
        }
        let public_http = match optional(&get, PUBLIC_HTTP)?.as_deref() {
            None | Some("false") => false,
            Some("true") => true,
            _ => return Err(ConfigError::Invalid(PUBLIC_HTTP, Invalid::NotBoolean)),
        };
        let udp_loopback = match optional(&get, UDP_LOOPBACK)?.as_deref() {
            None | Some("false") => false,
            Some("true") => true,
            _ => return Err(ConfigError::Invalid(UDP_LOOPBACK, Invalid::NotBoolean)),
        };
        let tcp_loopback = match optional(&get, TCP_LOOPBACK)?.as_deref() {
            None | Some("false") => false,
            Some("true") => true,
            _ => return Err(ConfigError::Invalid(TCP_LOOPBACK, Invalid::NotBoolean)),
        };
        let ephemeral = match optional(&get, QUIC_EPHEMERAL)?.as_deref() {
            None | Some("false") => false,
            Some("true") => true,
            _ => return Err(ConfigError::Invalid(QUIC_EPHEMERAL, Invalid::NotBoolean)),
        };
        let tcp_ports = optional(&get, PUBLIC_TCP_PORTS)?;
        let udp_ports = optional(&get, PUBLIC_UDP_PORTS)?;
        let reserved = |listen: SocketAddr| {
            [
                management_listen.port(),
                application_listen.port(),
                listen.port(),
            ]
        };
        let quic = match (
            optional(&get, QUIC_LISTEN)?,
            optional(&get, QUIC_CERT_DER)?,
            optional(&get, QUIC_KEY_DER)?,
            optional(&get, QUIC_AUTHORITY)?,
        ) {
            (None, None, None, None)
                if !tcp_loopback
                    && !udp_loopback
                    && tcp_ports.is_none()
                    && udp_ports.is_none()
                    && !ephemeral =>
            {
                None
            }
            (Some(listen_value), None, None, Some(authority)) if ephemeral => {
                let listen = listen_value
                    .parse()
                    .map_err(|_| ConfigError::Invalid(QUIC_LISTEN, Invalid::NotSocketAddress))?;
                if !is_canonical_origin(&format!("https://{authority}")) {
                    return Err(ConfigError::Invalid(QUIC_AUTHORITY, Invalid::NotAuthority));
                }
                Some(QuicHostConfig {
                    tcp: PortExposure::parse(
                        PUBLIC_TCP_PORTS,
                        tcp_ports,
                        tcp_loopback,
                        reserved(listen),
                    )?,
                    udp: PortExposure::parse(
                        PUBLIC_UDP_PORTS,
                        udp_ports,
                        udp_loopback,
                        reserved(listen),
                    )?,
                    listen,
                    credentials: QuicCredentials::Ephemeral,
                    authority,
                })
            }
            (Some(_), Some(_), Some(_), Some(_)) if ephemeral => {
                return Err(ConfigError::Invalid(
                    QUIC_EPHEMERAL,
                    Invalid::ConflictingQuicCredentials,
                ));
            }
            (Some(listen_value), Some(certificate_value), Some(key_value), Some(authority)) => {
                let listen = listen_value
                    .parse()
                    .map_err(|_| ConfigError::Invalid(QUIC_LISTEN, Invalid::NotSocketAddress))?;
                let certificate_der = absolute(QUIC_CERT_DER, &certificate_value)?;
                let private_key_der = absolute(QUIC_KEY_DER, &key_value)?;
                if !is_canonical_origin(&format!("https://{authority}")) {
                    return Err(ConfigError::Invalid(QUIC_AUTHORITY, Invalid::NotAuthority));
                }
                Some(QuicHostConfig {
                    tcp: PortExposure::parse(
                        PUBLIC_TCP_PORTS,
                        tcp_ports,
                        tcp_loopback,
                        reserved(listen),
                    )?,
                    udp: PortExposure::parse(
                        PUBLIC_UDP_PORTS,
                        udp_ports,
                        udp_loopback,
                        reserved(listen),
                    )?,
                    listen,
                    credentials: QuicCredentials::Files {
                        certificate_der,
                        private_key_der,
                    },
                    authority,
                })
            }
            _ => return Err(ConfigError::Invalid(QUIC_LISTEN, Invalid::IncompleteQuic)),
        };
        let integrated = IntegratedConfig::parse(
            &get,
            &domain,
            trusted_http_zone.as_deref(),
            provision_public_key.is_some(),
        )?;
        Ok(Self {
            integrated,
            domain,
            trusted_http_zone,
            provision_public_key,
            state_dir,
            management_listen,
            application_listen,
            public_http,
            websocket_hosts,
            owner_public_key,
            quic,
        })
    }
}

fn optional(
    get: &impl Fn(&str) -> Option<String>,
    key: &'static str,
) -> Result<Option<String>, ConfigError> {
    match get(key) {
        None => Ok(None),
        Some(value) if value.trim().is_empty() => Err(ConfigError::Missing(key)),
        Some(value) => Ok(Some(value)),
    }
}

/// Connector settings. Destinations are never configured here: the connector
/// resolves only locally approved destinations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectorConfig {
    pub state_dir: PathBuf,
    /// User-restricted local control socket.
    pub control_socket: PathBuf,
}

impl ConnectorConfig {
    pub const KEYS: [&'static str; 2] = [STATE_DIR, CONTROL_SOCKET];

    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let state_dir = absolute(STATE_DIR, &required(&get, STATE_DIR)?)?;
        let control_socket = match get(CONTROL_SOCKET) {
            Some(value) => absolute(CONTROL_SOCKET, &value)?,
            None => state_dir.join("control.sock"),
        };
        Ok(Self {
            state_dir,
            control_socket,
        })
    }

    /// Resolve CLI/connector state directory from `CARROTHOLE_STATE_DIR` if set,
    /// otherwise default to a private per-user directory (`$XDG_STATE_HOME/carrothole`
    /// or `$HOME/.carrothole` on Unix; `%LOCALAPPDATA%\carrothole` or
    /// `%USERPROFILE%\.carrothole` on Windows).
    pub fn from_lookup_or_default(
        get: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ConfigError> {
        if let Some(value) = get(STATE_DIR)
            && !value.trim().is_empty()
        {
            return Self::from_lookup(get);
        }
        let state_dir = default_state_dir(&get).ok_or(ConfigError::Missing(STATE_DIR))?;
        let control_socket = match get(CONTROL_SOCKET) {
            Some(value) => absolute(CONTROL_SOCKET, &value)?,
            None => state_dir.join("control.sock"),
        };
        Ok(Self {
            state_dir,
            control_socket,
        })
    }
}

fn default_state_dir(get: &impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let abs = |key: &str| {
        get(key)
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    #[cfg(unix)]
    {
        if let Some(xdg) = abs("XDG_STATE_HOME") {
            return Some(xdg.join("carrothole"));
        }
        abs("HOME").map(|home| home.join(".carrothole"))
    }
    #[cfg(windows)]
    {
        if let Some(local) = abs("LOCALAPPDATA") {
            return Some(local.join("carrothole"));
        }
        abs("USERPROFILE").map(|profile| profile.join(".carrothole"))
    }
}

/// Reject any `CARROTHOLE_*` name that neither config type defines, so a
/// misspelled required setting cannot silently fall back to nothing.
pub fn reject_unknown<'a>(
    names: impl IntoIterator<Item = &'a str>,
    known: &[&str],
) -> Result<(), ConfigError> {
    let known: BTreeSet<&str> = known.iter().copied().collect();
    for name in names {
        if name.starts_with("CARROTHOLE_") && !known.contains(name) {
            return Err(ConfigError::Unknown(name.to_owned()));
        }
    }
    Ok(())
}

fn required(
    get: &impl Fn(&str) -> Option<String>,
    key: &'static str,
) -> Result<String, ConfigError> {
    match get(key) {
        None => Err(ConfigError::Missing(key)),
        Some(v) if v.trim().is_empty() => Err(ConfigError::Missing(key)),
        Some(v) => Ok(v),
    }
}

fn absolute(key: &'static str, value: &str) -> Result<PathBuf, ConfigError> {
    let path = PathBuf::from(value);
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(ConfigError::Invalid(key, Invalid::NotAbsolutePath))
    }
}

fn socket(
    key: &'static str,
    get: &impl Fn(&str) -> Option<String>,
) -> Result<SocketAddr, ConfigError> {
    required(get, key)?
        .parse()
        .map_err(|_| ConfigError::Invalid(key, Invalid::NotSocketAddress))
}

fn public_key(key: &'static str, value: &str) -> Result<OwnerKeyCommitment, ConfigError> {
    let invalid = ConfigError::Invalid(key, Invalid::NotPublicKey);
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid);
    }
    let mut bytes = [0; 32];
    for (i, out) in bytes.iter_mut().enumerate() {
        *out = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).map_err(|_| invalid.clone())?;
    }
    Ok(OwnerKeyCommitment::from_bytes(bytes))
}

fn valid_domain(value: &str) -> bool {
    if value.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = value.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        // An all-numeric final label would make this an address, not a name.
        && !labels[labels.len() - 1].bytes().all(|b| b.is_ascii_digit())
}
