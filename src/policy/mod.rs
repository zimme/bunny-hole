//! Durable grants and route approvals (A04).
//!
//! An owner may grant access at enrollment or later. Each grant covers one
//! exact web name, one protocol-specific public port range, or temporary loopback HTTP
//! on one available single-label name per request in an explicitly approved zone. Grants
//! have bounded route lifetimes, quotas and absolute expiries. Exact grants do not overlap
//! across enrollments, and no grant can open a reserved name or infrastructure port.
//!
//! A device asks for one exact route. The request names an operation ID, a public
//! binding (or asks for allocation from its grant), and an exact destination with its
//! scheme. It gets a unique ID and an immutable canonical digest over enrollment,
//! grant, public binding, destination scheme and address, server name and trust root,
//! private-network consent, persistence, lifetime and policy revision. An automatic
//! grant approves it at once; a confirmation grant waits for one owner command naming
//! that digest. A viewer never selects a tunnel or destination: only the device's own
//! request does, and only inside its owner's grant.
//!
//! Every owner mutation runs in one store transaction that checks the command's
//! action, that its signer is still active, that the object's recomputed digest equals
//! the command subject and that the expected revision is current; it then updates
//! state, advances the enrollment revision, appends an audit event and (through schema
//! triggers) ends dependent grants and requests and queues disconnect or cleanup work.
//! Terminal states are enforced by the schema, so revocation wins against any delayed
//! confirmation, session issuance or provisioning callback that rechecks with
//! [`check_authorization`] in its own transaction.

mod store;

pub(crate) use store::begin as begin_policy_write;
pub use store::{
    AUDIT_RETENTION, MAX_CLOCK_JUMP, MAX_DEVICE_AUDIT, MAX_PENDING_CLEANUP, MAX_RETAINED_REQUESTS,
    PolicyAuditRecord, WorkItem, WorkKind, check_authorization, check_enrollment_active,
};

use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU16;

use crate::Consent;
use crate::identity::{EnrollmentId, Entropy, EntropyUnavailable, hex, push_bytes};
use crate::owner::ObjectDigest;
use crate::store::StoreError;

/// Authorization decision format version returned to A05 and A06.
pub const DECISION_VERSION: u16 = 1;
/// Active grants per enrollment (also enforced by the schema).
pub const MAX_GRANTS: u32 = 64;
/// Open (awaiting or approved) requests one grant may hold.
pub const MAX_QUOTA: u32 = 64;
/// Longest route lifetime a grant may allow: 30 days.
pub const MAX_ROUTE_LIFETIME: u64 = 30 * 24 * 60 * 60;
/// Longest grant lifetime: 366 days.
pub const MAX_GRANT_LIFETIME: u64 = 366 * 24 * 60 * 60;
/// A confirmation request waits at most this long for the owner.
pub const CONFIRMATION_WINDOW: u64 = 15 * 60;
/// Largest port range one grant may cover.
pub const MAX_PORT_RANGE: u32 = 4096;

macro_rules! opaque_id {
    ($name:ident, $prefix:literal) => {
        #[doc = concat!("Random opaque 128-bit identifier, rendered `", $prefix, "` + 32 hex digits.")]
        #[derive(Clone, Copy, Eq, PartialEq, Hash)]
        pub struct $name(pub(crate) [u8; 16]);

        impl $name {
            pub fn random(entropy: &mut dyn Entropy) -> Result<Self, EntropyUnavailable> {
                let mut id = [0; 16];
                entropy.fill(&mut id)?;
                Ok(Self(id))
            }

            pub fn from_bytes(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }

            pub fn parse(text: &str) -> Option<Self> {
                let digits = text.strip_prefix($prefix)?;
                if digits.len() != 32
                    || !digits
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return None;
                }
                let mut id = [0; 16];
                for (i, out) in id.iter_mut().enumerate() {
                    *out = u8::from_str_radix(&digits[2 * i..2 * i + 2], 16).ok()?;
                }
                Some(Self(id))
            }

            pub fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!($prefix, "{}"), hex(&self.0))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, f)
            }
        }
    };
}

opaque_id!(GrantId, "grt_");
opaque_id!(RequestId, "req_");
opaque_id!(OperationId, "op_");

/// Exact public web name: lowercase ASCII DNS labels, at least two, final label not
/// numeric. Never a wildcard, never normalized: what the owner granted is matched
/// byte for byte.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Hostname(String);

impl Hostname {
    pub fn parse(text: &str) -> Result<Self, PolicyError> {
        if dns_name(text, 2) && !text.rsplit('.').next().is_some_and(all_digits) {
            Ok(Self(text.to_owned()))
        } else {
            Err(PolicyError::InvalidName)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Strictly below `parent` (`a.example.com` is under `example.com`; the name
    /// itself is not).
    pub fn is_under(&self, parent: &Hostname) -> bool {
        self.0
            .strip_suffix(parent.as_str())
            .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.'))
    }
}

/// TLS server name the connector verifies on an HTTPS origin. One or more labels.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ServerName(String);

impl ServerName {
    pub fn parse(text: &str) -> Result<Self, PolicyError> {
        if dns_name(text, 1) && !text.rsplit('.').next().is_some_and(all_digits) {
            Ok(Self(text.to_owned()))
        } else {
            Err(PolicyError::InvalidName)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn all_digits(label: &str) -> bool {
    label.bytes().all(|b| b.is_ascii_digit())
}

fn dns_name(text: &str, min_labels: usize) -> bool {
    text.len() <= 253
        && text.split('.').count() >= min_labels
        && text.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

/// SHA-256 of the DER certificate the connector must anchor private TLS to. HTTPS
/// destinations require one explicitly: there is no implicit public trust.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct TrustRoot(pub [u8; 32]);

impl fmt::Debug for TrustRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TrustRoot({})", hex(&self.0))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Protocol {
    Http,
    Tcp,
    Udp,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        [Self::Http, Self::Tcp, Self::Udp]
            .into_iter()
            .find(|p| p.as_str() == text)
    }
}

/// Inclusive public port range.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct PortRange {
    low: NonZeroU16,
    high: NonZeroU16,
}

impl PortRange {
    pub fn new(low: u16, high: u16) -> Result<Self, PolicyError> {
        let (Some(l), Some(h)) = (NonZeroU16::new(low), NonZeroU16::new(high)) else {
            return Err(PolicyError::InvalidPorts);
        };
        if l > h || u32::from(high - low) + 1 > MAX_PORT_RANGE {
            return Err(PolicyError::InvalidPorts);
        }
        Ok(Self { low: l, high: h })
    }

    pub fn single(port: NonZeroU16) -> Self {
        Self {
            low: port,
            high: port,
        }
    }

    pub fn low(&self) -> NonZeroU16 {
        self.low
    }

    pub fn high(&self) -> NonZeroU16 {
        self.high
    }

    pub fn contains(&self, port: NonZeroU16) -> bool {
        self.low <= port && port <= self.high
    }

    fn overlaps(&self, other: &Self) -> bool {
        self.low <= other.high && other.low <= self.high
    }
}

/// What one grant covers.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum GrantScope {
    Http(Hostname),
    /// On-demand exact names, one label below the signed zone.
    HttpDynamic(Hostname),
    Tcp(PortRange),
    Udp(PortRange),
}

impl GrantScope {
    pub fn protocol(&self) -> Protocol {
        match self {
            Self::Http(_) | Self::HttpDynamic(_) => Protocol::Http,
            Self::Tcp(_) => Protocol::Tcp,
            Self::Udp(_) => Protocol::Udp,
        }
    }

    fn overlaps(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Http(a), Self::Http(b)) => a == b,
            (Self::Tcp(a), Self::Tcp(b)) | (Self::Udp(a), Self::Udp(b)) => a.overlaps(b),
            _ => false,
        }
    }
}

/// Owner-chosen grant terms. Immutable once stored; a change is a revocation plus a
/// new grant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GrantSpec {
    pub scope: GrantScope,
    pub consent: Consent,
    /// Routes may target a private (non-loopback) network address.
    pub private_network: bool,
    /// Routes may be persistent reservations.
    pub persistent: bool,
    /// Longest lifetime of one route, in seconds.
    pub max_lifetime: u64,
    /// Open requests this grant may hold at once.
    pub quota: u32,
    /// Absolute exclusive expiry, Unix seconds.
    pub expires_at: u64,
}

/// An enrollment approval or access extension has a bounded set of scopes.
pub const MAX_INITIAL_GRANTS: usize = 16;

/// Fixed-width enrollment and creation digests bind every displayed permission.
/// Identity-only approval deliberately retains the original enrollment digest.
pub fn approval_digest(
    identity: ObjectDigest,
    id: &EnrollmentId,
    grants: &[GrantSpec],
) -> ObjectDigest {
    if grants.is_empty() {
        return identity;
    }
    grant_batch_digest("enrollment-grants", identity, id, grants)
}

/// Subject for adding an ordered list of exact permissions to an active enrollment.
pub fn access_extension_digest(
    identity: ObjectDigest,
    id: &EnrollmentId,
    grants: &[GrantSpec],
) -> ObjectDigest {
    grant_batch_digest("enrollment-access-extension", identity, id, grants)
}

/// Passkey-approved limits for temporary loopback HTTP on available exact names.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedHttpSpec {
    pub zone: Hostname,
    pub max_lifetime: u64,
    pub quota: u32,
    pub expires_at: u64,
}

impl TrustedHttpSpec {
    fn grant(&self) -> GrantSpec {
        GrantSpec {
            scope: GrantScope::HttpDynamic(self.zone.clone()),
            consent: Consent::Automatic,
            private_network: false,
            persistent: false,
            max_lifetime: self.max_lifetime,
            quota: self.quota,
            expires_at: self.expires_at,
        }
    }

    fn validate(&self, reserved: &Reserved, now: u64) -> Result<(), PolicyError> {
        if reserved.trusted_http_zone() != Some(&self.zone) {
            return Err(PolicyError::OutsideZone);
        }
        self.grant().validate_limits(now)
    }
}

/// Subject of an enrollment approval or access extension with trusted HTTP.
/// `base` is the existing approval or extension digest over the ordered exact grants.
pub fn trusted_http_approval_digest(
    base: ObjectDigest,
    enrollment: &EnrollmentId,
    terms: &TrustedHttpSpec,
    extend_access: bool,
) -> ObjectDigest {
    let kind = if extend_access {
        "enrollment-trusted-http-extension"
    } else {
        "enrollment-trusted-http"
    };
    let grant = terms.grant().creation_digest(enrollment);
    let mut canonical = [0; 64];
    canonical[..32].copy_from_slice(base.as_bytes());
    canonical[32..].copy_from_slice(grant.as_bytes());
    ObjectDigest::of(kind, &canonical)
}

fn grant_batch_digest(
    kind: &str,
    identity: ObjectDigest,
    id: &EnrollmentId,
    grants: &[GrantSpec],
) -> ObjectDigest {
    let mut canonical = identity.as_bytes().to_vec();
    for spec in grants {
        canonical.extend_from_slice(spec.creation_digest(id).as_bytes());
    }
    ObjectDigest::of(kind, &canonical)
}

impl GrantSpec {
    fn validate(&self, reserved: &Reserved, now: u64) -> Result<(), PolicyError> {
        self.validate_limits(now)?;
        reserved.check(&self.scope)
    }

    fn validate_limits(&self, now: u64) -> Result<(), PolicyError> {
        if !(1..=MAX_ROUTE_LIFETIME).contains(&self.max_lifetime) {
            return Err(PolicyError::InvalidLifetime);
        }
        if !(1..=MAX_QUOTA).contains(&self.quota) {
            return Err(PolicyError::InvalidQuota);
        }
        if self.expires_at <= now || self.expires_at > now.saturating_add(MAX_GRANT_LIFETIME) {
            return Err(PolicyError::InvalidLifetime);
        }
        Ok(())
    }

    /// Canonical bytes shown for approval. Every field is present and delimited.
    fn canonical(&self, out: &mut Vec<u8>) {
        let tag = match self.scope {
            GrantScope::HttpDynamic(_) => "http-dynamic",
            _ => self.scope.protocol().as_str(),
        };
        push_bytes(out, tag.as_bytes());
        match &self.scope {
            GrantScope::Http(name) | GrantScope::HttpDynamic(name) => {
                push_bytes(out, name.as_str().as_bytes());
            }
            GrantScope::Tcp(r) | GrantScope::Udp(r) => {
                let mut ports = [0; 4];
                ports[..2].copy_from_slice(&r.low.get().to_be_bytes());
                ports[2..].copy_from_slice(&r.high.get().to_be_bytes());
                push_bytes(out, &ports);
            }
        }
        push_bytes(out, consent_str(self.consent).as_bytes());
        push_bytes(
            out,
            &[u8::from(self.private_network), u8::from(self.persistent)],
        );
        push_bytes(out, &self.max_lifetime.to_be_bytes());
        push_bytes(out, &self.quota.to_be_bytes());
        push_bytes(out, &self.expires_at.to_be_bytes());
    }

    /// Subject of the `ChangeGrant` command that creates this grant for `enrollment`.
    pub fn creation_digest(&self, enrollment: &EnrollmentId) -> ObjectDigest {
        let mut m = Vec::new();
        push_bytes(&mut m, enrollment.as_bytes());
        self.canonical(&mut m);
        ObjectDigest::of("grant-create", &m)
    }
}

fn consent_str(consent: Consent) -> &'static str {
    match consent {
        Consent::Automatic => "automatic",
        Consent::Confirm => "confirm",
    }
}

/// Where grants may point. Web names must lie strictly inside the zone and never be
/// the zone apex, the management name, a name under it, or another reserved name.
/// Infrastructure ports (QUIC listener, management) are never granted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Reserved {
    zone: Hostname,
    management: Hostname,
    trusted_http_zone: Option<Hostname>,
    names: Vec<Hostname>,
    tcp: Vec<NonZeroU16>,
    udp: Vec<NonZeroU16>,
}

impl Reserved {
    pub fn new(
        zone: Hostname,
        management: Hostname,
        tcp: Vec<NonZeroU16>,
        udp: Vec<NonZeroU16>,
    ) -> Self {
        Self {
            zone,
            management,
            trusted_http_zone: None,
            names: Vec::new(),
            tcp,
            udp,
        }
    }

    /// Reserve one more exact name inside the zone.
    pub fn reserve_name(mut self, name: Hostname) -> Self {
        self.names.push(name);
        self
    }

    /// Enable trusted HTTP in the site's own zone or one configured child zone.
    pub fn with_trusted_http_zone(mut self, zone: Hostname) -> Self {
        self.trusted_http_zone = Some(zone);
        self
    }

    pub fn trusted_http_zone(&self) -> Option<&Hostname> {
        let zone = self.trusted_http_zone.as_ref()?;
        if zone == &self.zone {
            return Some(zone);
        }
        let label = single_label_below(zone, &self.zone)?;
        (self.check_name(zone).is_ok() && !protected_http_label(label)).then_some(zone)
    }

    fn check_trusted_http_name(&self, zone: &Hostname, name: &Hostname) -> Result<(), PolicyError> {
        if self.trusted_http_zone() != Some(zone) {
            return Err(PolicyError::OutsideZone);
        }
        self.check_name(name)?;
        let label = single_label_below(name, zone).ok_or(PolicyError::OutsideZone)?;
        if protected_http_label(label) {
            return Err(PolicyError::Reserved);
        }
        Ok(())
    }

    fn check_name(&self, name: &Hostname) -> Result<(), PolicyError> {
        if name == &self.zone
            || name == &self.management
            || name.is_under(&self.management)
            || self.names.contains(name)
        {
            return Err(PolicyError::Reserved);
        }
        if !name.is_under(&self.zone) {
            return Err(PolicyError::OutsideZone);
        }
        Ok(())
    }

    fn check(&self, scope: &GrantScope) -> Result<(), PolicyError> {
        let reserved = match scope {
            GrantScope::Http(name) => return self.check_name(name),
            GrantScope::HttpDynamic(_) => return Err(PolicyError::WrongAction),
            GrantScope::Tcp(r) => self.tcp.iter().any(|p| r.contains(*p)),
            GrantScope::Udp(r) => self.udp.iter().any(|p| r.contains(*p)),
        };
        if reserved {
            return Err(PolicyError::Reserved);
        }
        Ok(())
    }

    fn port(&self, protocol: Protocol, port: NonZeroU16) -> bool {
        match protocol {
            Protocol::Http => false,
            Protocol::Tcp => self.tcp.contains(&port),
            Protocol::Udp => self.udp.contains(&port),
        }
    }
}

fn single_label_below<'a>(name: &'a Hostname, zone: &Hostname) -> Option<&'a str> {
    let label = name
        .as_str()
        .strip_suffix(zone.as_str())?
        .strip_suffix('.')?;
    (!label.is_empty() && !label.contains('.')).then_some(label)
}

pub(crate) fn protected_http_label(label: &str) -> bool {
    matches!(
        label,
        "carrothole"
            | "quic"
            | "www"
            | "mail"
            | "webmail"
            | "smtp"
            | "imap"
            | "pop"
            | "autoconfig"
            | "autodiscover"
            | "mta-sts"
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantStatus {
    Active,
    Expired,
    Revoked,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GrantView {
    pub id: GrantId,
    pub enrollment: EnrollmentId,
    /// Subject for a `ChangeGrant` command that revokes this grant.
    pub digest: ObjectDigest,
    /// Enrollment revision that created the grant.
    pub revision: u64,
    pub status: GrantStatus,
    pub spec: GrantSpec,
    pub created_at: u64,
}

/// Digest of a stored grant: distinct kind from creation, so a creation proof can
/// never revoke and the reverse.
fn grant_digest(id: &GrantId, enrollment: &EnrollmentId, spec: &GrantSpec) -> ObjectDigest {
    let mut m = Vec::new();
    push_bytes(&mut m, id.as_bytes());
    push_bytes(&mut m, enrollment.as_bytes());
    spec.canonical(&mut m);
    ObjectDigest::of("grant", &m)
}

/// The public side a device asks for. `None` asks for allocation from the matching
/// grant, never for implicit permission.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum PublicRequest {
    Http(Option<Hostname>),
    Tcp(Option<NonZeroU16>),
    Udp(Option<NonZeroU16>),
}

impl PublicRequest {
    pub fn protocol(&self) -> Protocol {
        match self {
            Self::Http(_) => Protocol::Http,
            Self::Tcp(_) => Protocol::Tcp,
            Self::Udp(_) => Protocol::Udp,
        }
    }
}

/// The exact public binding of a request.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum PublicBinding {
    Http(Hostname),
    Tcp(NonZeroU16),
    Udp(NonZeroU16),
}

impl PublicBinding {
    pub fn protocol(&self) -> Protocol {
        match self {
            Self::Http(_) => Protocol::Http,
            Self::Tcp(_) => Protocol::Tcp,
            Self::Udp(_) => Protocol::Udp,
        }
    }
}

/// Exact connector destination. HTTP routes target plain HTTP (the C01 default) or
/// HTTPS with a verified server name and an explicit trust root.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum Destination {
    Http(SocketAddr),
    Https {
        address: SocketAddr,
        server_name: ServerName,
        trust_root: TrustRoot,
    },
    Tcp(SocketAddr),
    Udp(SocketAddr),
}

impl Destination {
    /// The C01 grammar default: plain HTTP on IPv4 loopback.
    pub fn local_http(port: NonZeroU16) -> Self {
        Self::Http(SocketAddr::from(([127, 0, 0, 1], port.get())))
    }

    pub fn address(&self) -> SocketAddr {
        match self {
            Self::Http(a) | Self::Tcp(a) | Self::Udp(a) => *a,
            Self::Https { address, .. } => *address,
        }
    }

    fn scheme(&self) -> &'static str {
        match self {
            Self::Http(_) => "http",
            Self::Https { .. } => "https",
            Self::Tcp(_) => "tcp",
            Self::Udp(_) => "udp",
        }
    }

    fn protocol(&self) -> Protocol {
        match self {
            Self::Http(_) | Self::Https { .. } => Protocol::Http,
            Self::Tcp(_) => Protocol::Tcp,
            Self::Udp(_) => Protocol::Udp,
        }
    }

    /// Canonical form: IPv4-mapped IPv6 becomes IPv4, so one address has one encoding.
    fn canonical(self) -> Self {
        let fix = |a: SocketAddr| match a.ip() {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => SocketAddr::from((v4, a.port())),
                None => a,
            },
            IpAddr::V4(_) => a,
        };
        match self {
            Self::Http(a) => Self::Http(fix(a)),
            Self::Tcp(a) => Self::Tcp(fix(a)),
            Self::Udp(a) => Self::Udp(fix(a)),
            Self::Https {
                address,
                server_name,
                trust_root,
            } => Self::Https {
                address: fix(address),
                server_name,
                trust_root,
            },
        }
    }

    fn canonical_bytes(&self, out: &mut Vec<u8>) {
        push_bytes(out, self.scheme().as_bytes());
        let address = self.address();
        match address.ip() {
            IpAddr::V4(v4) => push_bytes(out, &v4.octets()),
            IpAddr::V6(v6) => push_bytes(out, &v6.octets()),
        }
        push_bytes(out, &address.port().to_be_bytes());
        match self {
            Self::Https {
                server_name,
                trust_root,
                ..
            } => {
                push_bytes(out, server_name.as_str().as_bytes());
                push_bytes(out, &trust_root.0);
            }
            _ => {
                push_bytes(out, b"");
                push_bytes(out, b"");
            }
        }
    }
}

/// Destination address class. Only loopback and, with explicit consent, private
/// network addresses are routable. Link-local (cloud metadata), public, multicast,
/// broadcast and unspecified addresses never are.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AddressClass {
    Loopback,
    Private,
    Forbidden,
}

fn classify(ip: IpAddr) -> AddressClass {
    match ip {
        IpAddr::V4(v4) if v4.is_loopback() => AddressClass::Loopback,
        IpAddr::V4(v4) if v4.is_private() => AddressClass::Private,
        IpAddr::V6(v6) if v6.is_loopback() => AddressClass::Loopback,
        // Cloud instance metadata inside private ranges is never a destination.
        IpAddr::V6(v6) if DENIED_V6.contains(&v6) => AddressClass::Forbidden,
        // Unique local fc00::/7.
        IpAddr::V6(v6) if (v6.segments()[0] & 0xfe00) == 0xfc00 => AddressClass::Private,
        _ => AddressClass::Forbidden,
    }
}

/// Private-range addresses that are never routable: AWS instance metadata (IPv6).
/// IPv4 metadata (169.254.0.0/16) is link-local and already forbidden.
const DENIED_V6: [Ipv6Addr; 1] = [Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)];

/// One exact route a device asks for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteSpec {
    pub public: PublicRequest,
    pub destination: Destination,
    /// Explicit consent to target a private, non-loopback address. Must be set
    /// exactly when the destination is not loopback.
    pub private_network: bool,
    pub persistent: bool,
    /// Requested route lifetime in seconds.
    pub lifetime: u64,
}

impl RouteSpec {
    fn validate(self) -> Result<Self, PolicyError> {
        // A scope ID or flow label has no stable meaning across hosts: refuse it
        // rather than store an address that means something else after restart.
        if let SocketAddr::V6(v6) = self.destination.address()
            && (v6.scope_id() != 0 || v6.flowinfo() != 0)
        {
            return Err(PolicyError::InvalidDestination);
        }
        let spec = Self {
            destination: self.destination.canonical(),
            ..self
        };
        if spec.public.protocol() != spec.destination.protocol() {
            return Err(PolicyError::ProtocolMismatch);
        }
        let address = spec.destination.address();
        if address.port() == 0 {
            return Err(PolicyError::InvalidDestination);
        }
        match (classify(address.ip()), spec.private_network) {
            (AddressClass::Loopback, false) | (AddressClass::Private, true) => {}
            (AddressClass::Private, false) => return Err(PolicyError::PrivateNetworkConsent),
            (AddressClass::Loopback, true) | (AddressClass::Forbidden, _) => {
                return Err(PolicyError::InvalidDestination);
            }
        }
        if !(1..=MAX_ROUTE_LIFETIME).contains(&spec.lifetime) {
            return Err(PolicyError::InvalidLifetime);
        }
        Ok(spec)
    }

    /// Digest of exactly what the device asked for under one operation ID. A replay
    /// with any different field is a conflict, never a substitution.
    fn intent(&self) -> ObjectDigest {
        let mut m = Vec::new();
        push_bytes(&mut m, self.public.protocol().as_str().as_bytes());
        match &self.public {
            PublicRequest::Http(name) => {
                push_bytes(&mut m, name.as_ref().map_or("", |n| n.as_str()).as_bytes())
            }
            PublicRequest::Tcp(port) | PublicRequest::Udp(port) => {
                push_bytes(&mut m, &port.map_or(0, |p| p.get()).to_be_bytes())
            }
        }
        self.destination.canonical_bytes(&mut m);
        push_bytes(
            &mut m,
            &[u8::from(self.private_network), u8::from(self.persistent)],
        );
        push_bytes(&mut m, &self.lifetime.to_be_bytes());
        ObjectDigest::of("route-intent", &m)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestStatus {
    /// Waiting for one matching owner confirmation until `confirm_by`.
    Awaiting,
    /// Ended by an explicit owner denial.
    Denied,
    Approved,
    Expired,
    Revoked,
    /// Ended by the device.
    Released,
}

impl RequestStatus {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Awaiting => "awaiting",
            Self::Denied => "denied",
            Self::Approved => "approved",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::Released => "released",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        [
            Self::Awaiting,
            Self::Denied,
            Self::Approved,
            Self::Expired,
            Self::Revoked,
            Self::Released,
        ]
        .into_iter()
        .find(|s| s.as_str() == text)
    }
}

/// A stored route request. Everything but `status` is immutable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteRequestView {
    pub id: RequestId,
    /// Subject for the `ConfirmRequest` command that approves exactly this request.
    pub digest: ObjectDigest,
    pub enrollment: EnrollmentId,
    pub grant: GrantId,
    pub operation: OperationId,
    /// Enrollment revision when the request was made.
    pub policy_revision: u64,
    pub public: PublicBinding,
    pub destination: Destination,
    pub private_network: bool,
    pub persistent: bool,
    pub lifetime: u64,
    pub status: RequestStatus,
    pub created_at: u64,
    pub confirm_by: Option<u64>,
    pub expires_at: u64,
}

impl RouteRequestView {
    fn compute_digest(&self) -> ObjectDigest {
        let mut m = Vec::new();
        push_bytes(&mut m, self.id.as_bytes());
        push_bytes(&mut m, self.enrollment.as_bytes());
        push_bytes(&mut m, self.grant.as_bytes());
        push_bytes(&mut m, self.public.protocol().as_str().as_bytes());
        match &self.public {
            PublicBinding::Http(name) => push_bytes(&mut m, name.as_str().as_bytes()),
            PublicBinding::Tcp(p) | PublicBinding::Udp(p) => {
                push_bytes(&mut m, &p.get().to_be_bytes())
            }
        }
        self.destination.canonical_bytes(&mut m);
        push_bytes(
            &mut m,
            &[u8::from(self.private_network), u8::from(self.persistent)],
        );
        push_bytes(&mut m, &self.lifetime.to_be_bytes());
        push_bytes(&mut m, &self.expires_at.to_be_bytes());
        push_bytes(&mut m, &self.policy_revision.to_be_bytes());
        ObjectDigest::of("route-request", &m)
    }
}

/// Versioned authorization decision for A05 (session) and A06 (routes). It is a
/// snapshot and cannot be constructed or altered outside this crate: before any
/// effect, pass it to [`check_authorization`] inside the effect's own store
/// transaction and act only on the decision that call returns.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Authorization {
    pub(crate) version: u16,
    pub(crate) request: RequestId,
    pub(crate) digest: ObjectDigest,
    pub(crate) enrollment: EnrollmentId,
    pub(crate) grant: GrantId,
    pub(crate) policy_revision: u64,
    pub(crate) public: PublicBinding,
    pub(crate) destination: Destination,
    pub(crate) persistent: bool,
    pub(crate) expires_at: u64,
}

impl Authorization {
    pub fn version(&self) -> u16 {
        self.version
    }

    pub fn request(&self) -> &RequestId {
        &self.request
    }

    pub fn digest(&self) -> &ObjectDigest {
        &self.digest
    }

    pub fn enrollment(&self) -> &EnrollmentId {
        &self.enrollment
    }

    pub fn grant(&self) -> &GrantId {
        &self.grant
    }

    /// Enrollment revision observed when the decision was read. It moves with
    /// unrelated owner changes; never compare it for equality.
    pub fn policy_revision(&self) -> u64 {
        self.policy_revision
    }

    pub fn public(&self) -> &PublicBinding {
        &self.public
    }

    pub fn destination(&self) -> &Destination {
        &self.destination
    }

    pub fn persistent(&self) -> bool {
        self.persistent
    }

    /// Absolute exclusive expiry.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Same request with the same terms (everything but the observed revision).
    fn same_terms(&self, other: &Self) -> bool {
        self.version == other.version
            && self.request == other.request
            && self.digest == other.digest
            && self.enrollment == other.enrollment
            && self.grant == other.grant
            && self.public == other.public
            && self.destination == other.destination
            && self.persistent == other.persistent
            && self.expires_at == other.expires_at
    }
}

/// Policy failures. Display never includes a presented value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyError {
    /// The command authorizes a different action.
    WrongAction,
    /// The passkey that signed the command was revoked after verification.
    SignerRevoked,
    /// The command subject is not this object's current digest.
    WrongSubject,
    /// The command's expected revision is no longer current.
    StaleRevision,
    /// Unknown object, or one the caller may not see. Deliberately identical.
    NotFound,
    /// The pending enrollment, grant, request or confirmation window ended.
    Expired,
    AlreadyActive,
    Revoked,
    /// The enrollment is not active (pending).
    NotActive,
    /// The request was already decided or released.
    AlreadyDecided,
    InvalidName,
    InvalidPorts,
    InvalidLifetime,
    InvalidQuota,
    InvalidDestination,
    ProtocolMismatch,
    /// A private-network destination without explicit consent.
    PrivateNetworkConsent,
    /// The grant does not permit private-network destinations.
    PrivateNetworkNotGranted,
    PersistentNotGranted,
    /// A reserved management name, apex or infrastructure port.
    Reserved,
    /// A web name outside the configured zone.
    OutsideZone,
    /// `now` is further ahead of the durable clock high-water mark than
    /// [`MAX_CLOCK_JUMP`]; the owner must confirm the clock first.
    ClockJump,
    /// An active grant already covers part of this scope.
    Overlap,
    GrantLimit,
    QuotaExceeded,
    /// No grant covers the request: default deny.
    NoGrant,
    /// Allocation matched more than one grant.
    Ambiguous,
    /// No free port remains in the grant's range.
    PoolExhausted,
    /// Another open request holds this exact public binding.
    BindingInUse,
    /// Cleanup cannot be acknowledged until the owning runtime verifies removal.
    CleanupUnverified,
    /// The operation ID was used with different request contents.
    Conflict,
    InvalidTime,
    IdCollision,
    EntropyUnavailable,
    Store(StoreError),
}

impl PolicyError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::WrongAction => "wrong-action",
            Self::SignerRevoked => "signer-revoked",
            Self::WrongSubject => "wrong-subject",
            Self::StaleRevision => "stale-revision",
            Self::NotFound => "not-found",
            Self::Expired => "expired",
            Self::AlreadyActive => "already-active",
            Self::Revoked => "revoked",
            Self::NotActive => "not-active",
            Self::AlreadyDecided => "already-decided",
            Self::InvalidName => "invalid-name",
            Self::InvalidPorts => "invalid-ports",
            Self::InvalidLifetime => "invalid-lifetime",
            Self::InvalidQuota => "invalid-quota",
            Self::InvalidDestination => "invalid-destination",
            Self::ProtocolMismatch => "protocol-mismatch",
            Self::PrivateNetworkConsent => "private-network-consent",
            Self::PrivateNetworkNotGranted => "private-network-not-granted",
            Self::PersistentNotGranted => "persistent-not-granted",
            Self::Reserved => "reserved",
            Self::OutsideZone => "outside-zone",
            Self::ClockJump => "clock-jump",
            Self::Overlap => "overlap",
            Self::GrantLimit => "grant-limit",
            Self::QuotaExceeded => "quota-exceeded",
            Self::NoGrant => "no-grant",
            Self::Ambiguous => "ambiguous",
            Self::PoolExhausted => "pool-exhausted",
            Self::BindingInUse => "binding-in-use",
            Self::CleanupUnverified => "cleanup-unverified",
            Self::Conflict => "conflict",
            Self::InvalidTime => "invalid-time",
            Self::IdCollision => "id-collision",
            Self::EntropyUnavailable => "entropy-unavailable",
            Self::Store(_) => "store",
        }
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(e) => e.fmt(f),
            other => write!(f, "policy rejected: {}", other.code()),
        }
    }
}

impl std::error::Error for PolicyError {}

impl From<StoreError> for PolicyError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<rusqlite::Error> for PolicyError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Store(error.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dashboard_route_digest_matches_the_approved_terms() {
        let request = RouteRequestView {
            id: RequestId::from_bytes([1; 16]),
            digest: ObjectDigest([0; 32]),
            enrollment: EnrollmentId::parse("enr_00112233445566778899aabbccddeeff").unwrap(),
            grant: GrantId::from_bytes([3; 16]),
            operation: OperationId::from_bytes([4; 16]),
            policy_revision: 2,
            public: PublicBinding::Tcp(NonZeroU16::new(3100).unwrap()),
            destination: Destination::Tcp("127.0.0.1:22".parse().unwrap()),
            private_network: false,
            persistent: false,
            lifetime: 60,
            status: RequestStatus::Awaiting,
            created_at: 1700000000,
            confirm_by: Some(1700000020),
            expires_at: 1700000060,
        };
        let actual = crate::identity::hex(&request.compute_digest().0);
        assert_eq!(
            actual,
            "b491afda08c9353196732cd098cb918853efc4e672e0a9fc48300040bfddb3cc"
        );
    }
}
