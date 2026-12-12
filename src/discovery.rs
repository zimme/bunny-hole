//! Pure parsing and candidate selection for Bunny Hole origin discovery.
//!
//! This module performs no DNS or HTTP requests. Callers may use the fallback origin
//! only when their resolver reports authoritative name absence.

const DESCRIPTOR_PATH: &str = "/.well-known/bunny-hole";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    primary_url: String,
    fallback_url: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryFailure {
    AuthoritativeNxDomain,
    NoAddress,
    Timeout,
    TlsError,
    Redirect,
    HttpStatus,
    InvalidDescriptor,
    IdentityMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryError {
    InvalidOrigin,
}

impl Discovery {
    /// Parse a bare DNS name or an explicit HTTPS origin.
    pub fn parse(input: &str) -> Result<Self, DiscoveryError> {
        if input.is_empty() || input.len() > 512 || !input.is_ascii() || input.trim() != input {
            return Err(DiscoveryError::InvalidOrigin);
        }

        if input.contains("://") {
            return Self::pinned(input);
        }

        let domain = validate_domain(input)?;
        let management = format!("bunny-hole.{domain}");
        // Validate the prefixed hostname too: valid apex names may already be at
        // the DNS total-length boundary.
        validate_domain(&management)?;
        Ok(Self {
            primary_url: descriptor_url(&format!("https://{management}")),
            fallback_url: Some(descriptor_url(&format!("https://{domain}"))),
        })
    }

    /// Create a reconnect policy pinned to one already selected HTTPS origin.
    /// This deliberately has no discovery fallback.
    pub fn pinned(origin: &str) -> Result<Self, DiscoveryError> {
        let origin = parse_https_origin(origin)?;
        Ok(Self {
            primary_url: descriptor_url(&origin),
            fallback_url: None,
        })
    }

    pub fn primary_url(&self) -> &str {
        &self.primary_url
    }

    fn fallback_url(&self) -> Option<&str> {
        self.fallback_url.as_deref()
    }

    /// Return the apex candidate only for authoritative NXDOMAIN.
    pub fn fallback_after(&self, failure: DiscoveryFailure) -> Option<&str> {
        if failure == DiscoveryFailure::AuthoritativeNxDomain {
            self.fallback_url()
        } else {
            None
        }
    }
}

fn descriptor_url(origin: &str) -> String {
    format!("{origin}{DESCRIPTOR_PATH}")
}

fn parse_https_origin(input: &str) -> Result<String, DiscoveryError> {
    if input.len() > 512 {
        return Err(DiscoveryError::InvalidOrigin);
    }
    let authority = input
        .get(..8)
        .filter(|scheme| scheme.eq_ignore_ascii_case("https://"))
        .and_then(|_| input.get(8..))
        .ok_or(DiscoveryError::InvalidOrigin)?;
    if authority.is_empty()
        || authority
            .chars()
            .any(|character| matches!(character, '?' | '#' | '@' | '%' | '\\'))
    {
        return Err(DiscoveryError::InvalidOrigin);
    }

    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.is_empty() || authority.contains('/') {
        return Err(DiscoveryError::InvalidOrigin);
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, raw_port)) => {
            if host.contains(':')
                || raw_port.is_empty()
                || raw_port.len() > 5
                || !raw_port.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(DiscoveryError::InvalidOrigin);
            }
            let parsed = raw_port
                .parse::<u16>()
                .ok()
                .filter(|value| *value != 0)
                .ok_or(DiscoveryError::InvalidOrigin)?;
            (host, Some(parsed))
        }
        None => (authority, None),
    };
    let host = validate_domain(host)?;
    Ok(match port {
        Some(port) => format!("https://{host}:{port}"),
        None => format!("https://{host}"),
    })
}

fn validate_domain(input: &str) -> Result<String, DiscoveryError> {
    if input.is_empty() || input.len() > 253 || !input.is_ascii() {
        return Err(DiscoveryError::InvalidOrigin);
    }
    let normalized = input.to_ascii_lowercase();
    let labels: Vec<&str> = normalized.split('.').collect();
    if labels.len() < 2
        || labels.iter().any(|label| {
            !(1..=63).contains(&label.len())
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        || labels.last().is_some_and(|label| is_numeric_label(label))
    {
        return Err(DiscoveryError::InvalidOrigin);
    }
    Ok(normalized)
}

fn is_numeric_label(label: &str) -> bool {
    label.bytes().all(|byte| byte.is_ascii_digit())
        || label
            .strip_prefix("0x")
            .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
}
