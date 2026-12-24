//! Pure command-line grammar and typed client intents.
//!
//! The caller passes arguments after the executable name. This module has no
//! process, environment, filesystem, network, or clock dependencies.

use std::fmt;
use std::num::NonZeroU16;

use crate::discovery::{Discovery, DiscoveryError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol {
    Http,
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Target {
    /// Local destination port only; this does not grant a public port.
    pub local_port: NonZeroU16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RouteTarget {
    Number(std::num::NonZeroU64),
    Request(String),
}

/// Parse a positive decimal tunnel number (without leading zeros) or a canonical `req_...` ID.
pub fn parse_route_target(value: &str) -> Option<RouteTarget> {
    if !value.is_empty() && !value.starts_with('0') && value.bytes().all(|b| b.is_ascii_digit()) {
        return value
            .parse::<u64>()
            .ok()
            .and_then(std::num::NonZeroU64::new)
            .map(RouteTarget::Number);
    }
    crate::policy::RequestId::parse(value).map(|_| RouteTarget::Request(value.to_owned()))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Intent {
    Login {
        discovery: Discovery,
        label: Option<String>,
    },
    Publish {
        protocol: Protocol,
        target: Target,
        /// HTTP label. `None` leaves name selection to authorized policy.
        name: Option<String>,
        /// TCP/UDP public port. `None` requests policy controlled allocation.
        public_port: Option<NonZeroU16>,
        persistent: bool,
    },
    Status,
    List,
    Start {
        target: RouteTarget,
    },
    RouteStatus {
        target: RouteTarget,
    },
    Stop {
        target: RouteTarget,
    },
    StopAll,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedCommand {
    pub intent: Intent,
    pub json: bool,
    pub wait: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParseError {
    MissingCommand,
    UnknownCommand,
    MissingArgument,
    UnexpectedArgument,
    UnknownOption,
    DuplicateOption,
    UnsupportedOption,
    InvalidPort,
    InvalidName,
    InvalidLabel,
    InvalidTarget,
    InvalidDiscovery,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::MissingCommand => "missing command",
            Self::UnknownCommand => "unknown command",
            Self::MissingArgument => "missing required argument",
            Self::UnexpectedArgument => "unexpected argument",
            Self::UnknownOption => "unknown option",
            Self::DuplicateOption => "option specified more than once",
            Self::UnsupportedOption => "option is not supported by this command",
            Self::InvalidPort => "port must be an integer from 1 to 65535",
            Self::InvalidName => "name must be a lowercase DNS label",
            Self::InvalidLabel => {
                "label must be 1 to 64 printable ASCII characters without leading or trailing spaces"
            }
            Self::InvalidTarget => "expected a tunnel number (e.g. 1) or request ID (req_...)",
            Self::InvalidDiscovery => "invalid login origin",
        };
        f.write_str(message)
    }
}

impl std::error::Error for ParseError {}

/// Parse command arguments including global execution flags (`--json`, `--wait`).
pub fn parse_command(args: &[&str]) -> Result<ParsedCommand, ParseError> {
    let mut json = false;
    let mut wait = false;
    let mut filtered = Vec::with_capacity(args.len());
    for &arg in args {
        match arg {
            "--json" => {
                if json {
                    return Err(ParseError::DuplicateOption);
                }
                json = true;
            }
            "--wait" => {
                if wait {
                    return Err(ParseError::DuplicateOption);
                }
                wait = true;
            }
            other => filtered.push(other),
        }
    }
    let intent = parse(&filtered)?;
    if wait && !matches!(intent, Intent::Publish { .. } | Intent::Start { .. }) {
        return Err(ParseError::UnsupportedOption);
    }
    Ok(ParsedCommand { intent, json, wait })
}

/// Parse command arguments excluding the executable name.
pub fn parse(args: &[&str]) -> Result<Intent, ParseError> {
    let Some(command) = args.first().copied() else {
        return Err(ParseError::MissingCommand);
    };
    match command {
        "login" => parse_login(&args[1..]),
        "http" => parse_publish(Protocol::Http, &args[1..]),
        "tcp" => parse_publish(Protocol::Tcp, &args[1..]),
        "udp" => parse_publish(Protocol::Udp, &args[1..]),
        "list" | "ls" => {
            ensure_no_args(&args[1..])?;
            Ok(Intent::List)
        }
        "status" => match args.get(1..) {
            Some([]) => Ok(Intent::Status),
            Some([arg]) if arg.starts_with('-') => Err(ParseError::UnknownOption),
            Some([arg]) => {
                if let Some(target) = parse_route_target(arg) {
                    Ok(Intent::RouteStatus { target })
                } else {
                    Err(ParseError::UnexpectedArgument)
                }
            }
            _ => Err(ParseError::UnexpectedArgument),
        },
        "start" => Ok(Intent::Start {
            target: parse_target(&args[1..])?,
        }),
        "stop" if args.get(1..) == Some(&["--all"]) => Ok(Intent::StopAll),
        "stop" => Ok(Intent::Stop {
            target: parse_target(&args[1..])?,
        }),
        _ => Err(ParseError::UnknownCommand),
    }
}

fn parse_login(args: &[&str]) -> Result<Intent, ParseError> {
    let Some(origin) = args.first() else {
        return Err(ParseError::MissingArgument);
    };
    let mut label = None;
    let mut index = 1;
    while index < args.len() {
        match args[index] {
            "--label" => {
                if label.is_some() {
                    return Err(ParseError::DuplicateOption);
                }
                let Some(value) = args.get(index + 1) else {
                    return Err(ParseError::MissingArgument);
                };
                if !crate::identity::valid_label(value) {
                    return Err(ParseError::InvalidLabel);
                }
                label = Some((*value).to_owned());
                index += 2;
            }
            option if option.starts_with('-') => return Err(ParseError::UnknownOption),
            _ => return Err(ParseError::UnexpectedArgument),
        }
    }
    // Validate into a normalized type without resolving DNS or retaining an
    // arbitrary untrusted string in the resulting intent.
    Ok(Intent::Login {
        discovery: Discovery::parse(origin)
            .map_err(|DiscoveryError::InvalidOrigin| ParseError::InvalidDiscovery)?,
        label,
    })
}

fn parse_publish(protocol: Protocol, args: &[&str]) -> Result<Intent, ParseError> {
    let Some(local_port) = args.first() else {
        return Err(ParseError::MissingArgument);
    };
    let local_port = parse_port(local_port)?;
    let mut name = None;
    let mut public_port = None;
    let mut persistent = false;

    let mut index = 1;
    while index < args.len() {
        match args[index] {
            "--name" => {
                if name.is_some() {
                    return Err(ParseError::DuplicateOption);
                }
                if protocol != Protocol::Http {
                    return Err(ParseError::UnsupportedOption);
                }
                let Some(value) = args.get(index + 1) else {
                    return Err(ParseError::MissingArgument);
                };
                if !valid_label(value) {
                    return Err(ParseError::InvalidName);
                }
                name = Some((*value).to_owned());
                index += 2;
            }
            "--public-port" => {
                if public_port.is_some() {
                    return Err(ParseError::DuplicateOption);
                }
                if protocol == Protocol::Http {
                    return Err(ParseError::UnsupportedOption);
                }
                let Some(value) = args.get(index + 1) else {
                    return Err(ParseError::MissingArgument);
                };
                public_port = Some(parse_port(value)?);
                index += 2;
            }
            "--persistent" => {
                if persistent {
                    return Err(ParseError::DuplicateOption);
                }
                persistent = true;
                index += 1;
            }
            option if option.starts_with('-') => return Err(ParseError::UnknownOption),
            _ => return Err(ParseError::UnexpectedArgument),
        }
    }

    Ok(Intent::Publish {
        protocol,
        target: Target { local_port },
        name,
        public_port,
        persistent,
    })
}

fn parse_target(args: &[&str]) -> Result<RouteTarget, ParseError> {
    if args.is_empty() {
        return Err(ParseError::MissingArgument);
    }
    if args.len() != 1 {
        return Err(ParseError::UnexpectedArgument);
    }
    let id = args[0];
    if id.starts_with('-') {
        return Err(ParseError::UnknownOption);
    }
    parse_route_target(id).ok_or(ParseError::InvalidTarget)
}

fn ensure_no_args(args: &[&str]) -> Result<(), ParseError> {
    if args.is_empty() {
        Ok(())
    } else if args[0].starts_with('-') {
        Err(ParseError::UnknownOption)
    } else {
        Err(ParseError::UnexpectedArgument)
    }
}

fn parse_port(value: &str) -> Result<NonZeroU16, ParseError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ParseError::InvalidPort);
    }
    value
        .parse::<u16>()
        .ok()
        .and_then(NonZeroU16::new)
        .ok_or(ParseError::InvalidPort)
}

fn valid_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-'
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn publish(
        protocol: Protocol,
        local: u16,
        name: Option<&str>,
        public: Option<u16>,
        persistent: bool,
    ) -> Intent {
        Intent::Publish {
            protocol,
            target: Target {
                local_port: NonZeroU16::new(local).unwrap(),
            },
            name: name.map(str::to_owned),
            public_port: public.and_then(NonZeroU16::new),
            persistent,
        }
    }

    #[test]
    fn parses_each_intent_and_preserves_omitted_values() {
        assert_eq!(
            parse(&["login", "example.com"]),
            Ok(Intent::Login {
                discovery: Discovery::parse("example.com").unwrap(),
                label: None,
            })
        );
        assert_eq!(
            parse(&["login", "example.com", "--label", "macbook-pro"]),
            Ok(Intent::Login {
                discovery: Discovery::parse("example.com").unwrap(),
                label: Some("macbook-pro".into()),
            })
        );
        assert_eq!(
            parse(&["login", "https://example.com:8443"]),
            Ok(Intent::Login {
                discovery: Discovery::parse("https://example.com:8443").unwrap(),
                label: None,
            })
        );
        assert_eq!(
            parse(&["http", "3000"]),
            Ok(publish(Protocol::Http, 3000, None, None, false))
        );
        assert_eq!(
            parse(&["http", "3000", "--name", "api", "--persistent"]),
            Ok(publish(Protocol::Http, 3000, Some("api"), None, true))
        );
        assert_eq!(
            parse(&["tcp", "22"]),
            Ok(publish(Protocol::Tcp, 22, None, None, false))
        );
        assert_eq!(
            parse(&["tcp", "22", "--public-port", "2222"]),
            Ok(publish(Protocol::Tcp, 22, None, Some(2222), false))
        );
        assert_eq!(
            parse(&["udp", "27015", "--persistent"]),
            Ok(publish(Protocol::Udp, 27015, None, None, true))
        );
        assert_eq!(parse(&["status"]), Ok(Intent::Status));
        assert_eq!(parse(&["list"]), Ok(Intent::List));
        assert_eq!(parse(&["ls"]), Ok(Intent::List));
        let id = "req_00000000000000000000000000000001";
        let one = std::num::NonZeroU64::new(1).unwrap();
        let two = std::num::NonZeroU64::new(2).unwrap();
        assert_eq!(
            parse(&["start", id]),
            Ok(Intent::Start {
                target: RouteTarget::Request(id.into())
            })
        );
        assert_eq!(
            parse(&["start", "2"]),
            Ok(Intent::Start {
                target: RouteTarget::Number(two)
            })
        );
        assert!(parse(&["start", "bogus"]).is_err());
        assert!(parse(&["start", id, "8080"]).is_err());
        assert_eq!(
            parse(&["status", id]),
            Ok(Intent::RouteStatus {
                target: RouteTarget::Request(id.into())
            })
        );
        assert_eq!(
            parse(&["status", "1"]),
            Ok(Intent::RouteStatus {
                target: RouteTarget::Number(one)
            })
        );
        assert_eq!(
            parse(&["stop", id]),
            Ok(Intent::Stop {
                target: RouteTarget::Request(id.into())
            })
        );
        assert_eq!(
            parse(&["stop", "1"]),
            Ok(Intent::Stop {
                target: RouteTarget::Number(one)
            })
        );
        assert_eq!(parse(&["stop", "--all"]), Ok(Intent::StopAll));
    }

    #[test]
    fn accepts_port_boundaries_and_dns_label_boundaries() {
        assert!(parse(&["http", "1", "--name", "a"]).is_ok());
        assert!(parse(&["tcp", "65535", "--public-port", "65535"]).is_ok());
        let label = format!("a{}", "b".repeat(62));
        assert!(parse(&["http", "80", "--name", &label]).is_ok());
        assert_eq!(
            parse(&["http", "80", "--name", &format!("a{}", "b".repeat(63))]),
            Err(ParseError::InvalidName)
        );
    }

    #[test]
    fn rejects_missing_unknown_duplicate_and_unexpected_arguments() {
        let cases: &[(&[&str], ParseError)] = &[
            (&[], ParseError::MissingCommand),
            (&["wat"], ParseError::UnknownCommand),
            (&["login"], ParseError::MissingArgument),
            (&["login", "one", "two"], ParseError::UnexpectedArgument),
            (
                &["login", "example.com", "--label"],
                ParseError::MissingArgument,
            ),
            (
                &["login", "example.com", "--label", "a", "--label", "b"],
                ParseError::DuplicateOption,
            ),
            (
                &["login", "example.com", "--label", " leading"],
                ParseError::InvalidLabel,
            ),
            (
                &["login", "example.com", "--label", ""],
                ParseError::InvalidLabel,
            ),
            (
                &["login", "example.com", "--label", "é"],
                ParseError::InvalidLabel,
            ),
            (
                &["login", "https://user:secret@example.com"],
                ParseError::InvalidDiscovery,
            ),
            (&["http"], ParseError::MissingArgument),
            (&["http", "80", "extra"], ParseError::UnexpectedArgument),
            (&["http", "80", "--other"], ParseError::UnknownOption),
            (
                &["http", "80", "--persistent", "--persistent"],
                ParseError::DuplicateOption,
            ),
            (
                &["http", "80", "--name", "a", "--name", "b"],
                ParseError::DuplicateOption,
            ),
            (&["tcp", "80", "--public-port"], ParseError::MissingArgument),
            (
                &["tcp", "80", "--public-port", "1", "--public-port", "2"],
                ParseError::DuplicateOption,
            ),
            (&["list", "extra"], ParseError::UnexpectedArgument),
            (&["status", "extra"], ParseError::UnexpectedArgument),
            (&["status", "0"], ParseError::UnexpectedArgument),
            (&["status", "01"], ParseError::UnexpectedArgument),
            (&["stop"], ParseError::MissingArgument),
            (&["stop", "id", "extra"], ParseError::UnexpectedArgument),
            (&["stop", "--help"], ParseError::UnknownOption),
            (&["stop", "--all", "extra"], ParseError::UnexpectedArgument),
        ];
        for (args, expected) in cases {
            assert_eq!(parse(args), Err(*expected), "args: {args:?}");
        }
    }

    #[test]
    fn rejects_invalid_ports_names_and_targets() {
        for value in ["0", "65536", "-1", "+1", "1.0", "port", ""] {
            assert_eq!(parse(&["http", value]), Err(ParseError::InvalidPort));
        }
        for label in ["", "-api", "api-", "api.test", "UPPER", "a_b", "é"] {
            assert_eq!(
                parse(&["http", "80", "--name", label]),
                Err(ParseError::InvalidName)
            );
        }
        for id in [
            "",
            "0",
            "01",
            "bogus",
            "two words",
            "has/slash",
            "has.dot",
            "é",
        ] {
            assert_eq!(parse(&["stop", id]), Err(ParseError::InvalidTarget));
            assert_eq!(parse(&["start", id]), Err(ParseError::InvalidTarget));
        }
    }

    #[test]
    fn rejects_options_on_wrong_commands_and_protocols() {
        assert_eq!(
            parse(&["http", "80", "--public-port", "8080"]),
            Err(ParseError::UnsupportedOption)
        );
        assert_eq!(
            parse(&["tcp", "22", "--name", "ssh"]),
            Err(ParseError::UnsupportedOption)
        );
        assert_eq!(parse(&["status", "--help"]), Err(ParseError::UnknownOption));
    }

    #[test]
    fn parses_json_and_wait_flags_strictly() {
        let parsed = parse_command(&["http", "3000", "--name", "api", "--wait", "--json"]).unwrap();
        assert!(parsed.json);
        assert!(parsed.wait);
        assert_eq!(
            parsed.intent,
            Intent::Publish {
                protocol: Protocol::Http,
                target: Target {
                    local_port: NonZeroU16::new(3000).unwrap(),
                },
                name: Some("api".into()),
                public_port: None,
                persistent: false,
            }
        );

        let st = parse_command(&["--json", "status"]).unwrap();
        assert!(st.json && !st.wait && st.intent == Intent::Status);

        let start = parse_command(&[
            "start",
            "req_0123456789abcdef0123456789abcdef",
            "--wait",
            "--json",
        ])
        .unwrap();
        assert!(start.json && start.wait);

        assert_eq!(
            parse_command(&["http", "3000", "--json", "--json"]),
            Err(ParseError::DuplicateOption)
        );
        assert_eq!(
            parse_command(&["http", "3000", "--wait", "--wait"]),
            Err(ParseError::DuplicateOption)
        );
        assert_eq!(
            parse_command(&["status", "--wait"]),
            Err(ParseError::UnsupportedOption)
        );
        assert_eq!(
            parse_command(&["list", "--wait"]),
            Err(ParseError::UnsupportedOption)
        );
        assert_eq!(
            parse_command(&["login", "example.com", "--wait"]),
            Err(ParseError::UnsupportedOption)
        );
        assert_eq!(
            parse_command(&["stop", "req_0123456789abcdef0123456789abcdef", "--wait"]),
            Err(ParseError::UnsupportedOption)
        );
        let stop_all = parse_command(&["stop", "--all", "--json"]).unwrap();
        assert!(stop_all.json && !stop_all.wait && stop_all.intent == Intent::StopAll);
        assert_eq!(
            parse_command(&["stop", "--all", "--wait"]),
            Err(ParseError::UnsupportedOption)
        );
    }
}
