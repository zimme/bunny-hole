//! Every read and continuation authenticates again. A cursor selects only a bounded,
//! immutable snapshot held by this process and expires after one minute.
use super::{
    Management,
    enrollment::{decode, error, render, reply},
    owner,
};
use crate::{
    identity::{EnrollmentId, OsEntropy, hex},
    owner::{
        CeremonyId, ObjectDigest, OwnerAction, OwnerAuthority, SessionToken, WriteSession,
        session_cookie,
    },
    policy::{GrantScope, GrantSpec, Hostname, PolicyError, PortRange, Reserved, TrustedHttpSpec},
    store::Store,
};
use bytes::Bytes;
use http::{Method, Request, Response, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type Output = Response<Full<Bytes>>;
const LIST: &str = "/api/v1/owner/enrollments";
const START: &str = "/api/v1/owner/commands/challenges";
const ITEMS: usize = 1024;
const SNAPSHOTS: usize = 8;
const ROUTE_SNAPSHOTS: usize = 4;
const MAX_ROUTE_SNAPSHOT_ITEMS: usize = 4_352;
const TTL: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct Pages(Vec<Snapshot>);
struct Snapshot {
    born: Instant,
    tag: String,
    next: String,
    offset: usize,
    filter: Option<String>,
    items: Vec<Value>,
}
fn opaque() -> Option<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).ok()?;
    Some(hex(&bytes))
}
fn invalid() -> Output {
    error(400, "invalid-request")
}
fn internal() -> Output {
    error(500, "internal")
}

#[derive(Default)]
struct Query {
    limit: Option<usize>,
    status: Option<String>,
    token: Option<String>,
}
impl Query {
    fn parse(raw: Option<&str>) -> Option<Self> {
        let mut query = Self::default();
        if let Some(raw) = raw {
            for pair in raw.split('&') {
                let (name, value) = pair.split_once('=')?;
                match name {
                    "limit"
                        if query.limit.is_none() && value.bytes().all(|b| b.is_ascii_digit()) =>
                    {
                        let n = value.parse().ok()?;
                        if !(1..=100).contains(&n) {
                            return None;
                        }
                        query.limit = Some(n)
                    }
                    "status"
                        if query.status.is_none()
                            && matches!(value, "pending" | "expired" | "active" | "revoked") =>
                    {
                        query.status = Some(value.to_owned())
                    }
                    "pageToken" if query.token.is_none() && decode::<16>(value).is_some() => {
                        query.token = Some(value.to_owned())
                    }
                    _ => return None,
                }
            }
        }
        Some(query)
    }
}
impl Pages {
    fn page(
        &mut self,
        query: Query,
        suggestions: &Value,
        load: impl FnOnce() -> Option<Vec<Value>>,
    ) -> Output {
        self.0.retain(|entry| entry.born.elapsed() < TTL);
        let Some(next) = opaque() else {
            return internal();
        };
        let mut snapshot = if let Some(token) = query.token {
            let Some(index) = self
                .0
                .iter()
                .position(|s| s.next == token && s.filter == query.status)
            else {
                return invalid();
            };
            self.0.swap_remove(index)
        } else {
            let Some(tag) = opaque() else {
                return internal();
            };
            let Some(mut items) = load() else {
                return internal();
            };
            if items.len() > ITEMS {
                return error(503, "busy");
            }
            if let Some(status) = &query.status {
                items.retain(|i| i["status"] == *status);
            }
            Snapshot {
                born: Instant::now(),
                tag,
                next: String::new(),
                offset: 0,
                filter: query.status,
                items,
            }
        };
        let end = (snapshot.offset + query.limit.unwrap_or(50)).min(snapshot.items.len());
        let more = end < snapshot.items.len();
        let body = json!({"suggestions":suggestions,"items":snapshot.items[snapshot.offset..end],"snapshot":snapshot.tag,"nextPageToken":more.then_some(&next)});
        if more {
            if self.0.len() >= SNAPSHOTS {
                return error(503, "busy");
            }
            snapshot.offset = end;
            snapshot.next = next;
            self.0.push(snapshot);
        }
        reply(200, body)
    }
}

#[derive(Default)]
pub(super) struct RoutePages(Vec<RouteSnapshot>);
struct RouteSnapshot {
    born: Instant,
    tag: String,
    next: String,
    enrollment: String,
    limit: usize,
    offset: usize,
    items: Vec<Value>,
}

#[derive(Default)]
struct RouteQuery {
    limit: Option<usize>,
    token: Option<String>,
}

impl RouteQuery {
    fn parse(raw: Option<&str>) -> Option<Self> {
        let mut query = Self::default();
        if let Some(raw) = raw {
            for pair in raw.split('&') {
                let (name, value) = pair.split_once('=')?;
                match name {
                    "limit"
                        if query.limit.is_none() && value.bytes().all(|b| b.is_ascii_digit()) =>
                    {
                        let limit = value.parse().ok()?;
                        if !(1..=100).contains(&limit) {
                            return None;
                        }
                        query.limit = Some(limit);
                    }
                    "pageToken" if query.token.is_none() && decode::<16>(value).is_some() => {
                        query.token = Some(value.to_owned());
                    }
                    _ => return None,
                }
            }
        }
        Some(query)
    }
}

impl RoutePages {
    fn page(
        &mut self,
        enrollment: &EnrollmentId,
        query: RouteQuery,
        load: impl FnOnce() -> Option<Vec<Value>>,
    ) -> Output {
        self.0.retain(|entry| entry.born.elapsed() < TTL);
        let enrollment = enrollment.to_string();
        let limit = query.limit.unwrap_or(50);
        let Some(next) = opaque() else {
            return internal();
        };
        let mut snapshot =
            if let Some(token) = query.token {
                let Some(index) = self.0.iter().position(|s| {
                    s.next == token && s.enrollment == enrollment && s.limit == limit
                }) else {
                    return invalid();
                };
                self.0.swap_remove(index)
            } else {
                let Some(tag) = opaque() else {
                    return internal();
                };
                let Some(items) = load() else {
                    return internal();
                };
                if items.len() > MAX_ROUTE_SNAPSHOT_ITEMS {
                    return error(503, "busy");
                }
                RouteSnapshot {
                    born: Instant::now(),
                    tag,
                    next: String::new(),
                    enrollment,
                    limit,
                    offset: 0,
                    items,
                }
            };
        let end = (snapshot.offset + limit).min(snapshot.items.len());
        let more = end < snapshot.items.len();
        let body = json!({
            "items":snapshot.items[snapshot.offset..end],
            "snapshot":snapshot.tag,
            "nextPageToken":more.then_some(&next)
        });
        if more {
            if self.0.len() >= ROUTE_SNAPSHOTS {
                return error(503, "busy");
            }
            snapshot.offset = end;
            snapshot.next = next;
            self.0.push(snapshot);
        }
        reply(200, body)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Command {
    verifier: String,
    action: String,
    subject: String,
    expected_revision: u64,
    ceremony: Option<String>,
    assertion: Option<owner::AssertionInput>,
    #[serde(default)]
    initial_grants: Vec<CreateGrantInput>,
    #[serde(default)]
    extend_access: bool,
    trusted_http: Option<TrustedHttpInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct TrustedHttpInput {
    zone: String,
    max_lifetime_seconds: u64,
    quota: u32,
    expires_at: u64,
}

impl TrustedHttpInput {
    fn terms(&self) -> Option<TrustedHttpSpec> {
        Some(TrustedHttpSpec {
            zone: Hostname::parse(&self.zone).ok()?,
            max_lifetime: self.max_lifetime_seconds,
            quota: self.quota,
            expires_at: self.expires_at,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CreateGrantInput {
    scope: GrantScopeInput,
    consent: String,
    private_network: bool,
    persistent: bool,
    max_lifetime_seconds: u64,
    quota: u32,
    expires_at: u64,
    authorization: Option<GrantProofInput>,
}

#[derive(Deserialize)]
#[serde(tag = "protocol", rename_all = "lowercase", deny_unknown_fields)]
enum GrantScopeInput {
    Http { hostname: String },
    Tcp { ports: PortsInput },
    Udp { ports: PortsInput },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PortsInput {
    first: u16,
    last: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct GrantProofInput {
    ceremony: String,
    verifier: String,
    action: String,
    subject: String,
    expected_revision: u64,
    assertion: owner::AssertionInput,
}

enum WriteInput {
    Command(Command),
    CreateGrant(CreateGrantInput),
}

fn grant_spec(input: &CreateGrantInput) -> Option<GrantSpec> {
    let scope = match &input.scope {
        GrantScopeInput::Http { hostname } => GrantScope::Http(Hostname::parse(hostname).ok()?),
        GrantScopeInput::Tcp { ports } => {
            GrantScope::Tcp(PortRange::new(ports.first, ports.last).ok()?)
        }
        GrantScopeInput::Udp { ports } => {
            GrantScope::Udp(PortRange::new(ports.first, ports.last).ok()?)
        }
    };
    let consent = match input.consent.as_str() {
        "automatic" => crate::Consent::Automatic,
        "confirm" => crate::Consent::Confirm,
        _ => return None,
    };
    Some(GrantSpec {
        scope,
        consent,
        private_network: input.private_network,
        persistent: input.persistent,
        max_lifetime: input.max_lifetime_seconds,
        quota: input.quota,
        expires_at: input.expires_at,
    })
}

fn render_grant(grant: &crate::policy::GrantView) -> Value {
    let scope = match &grant.spec.scope {
        GrantScope::Http(hostname) => json!({"protocol":"http","hostname":hostname.as_str()}),
        GrantScope::HttpDynamic(zone) => json!({"protocol":"http-dynamic","zone":zone.as_str()}),
        GrantScope::Tcp(ports) => {
            json!({"protocol":"tcp","ports":{"first":ports.low().get(),"last":ports.high().get()}})
        }
        GrantScope::Udp(ports) => {
            json!({"protocol":"udp","ports":{"first":ports.low().get(),"last":ports.high().get()}})
        }
    };
    json!({
        "id":grant.id.to_string(), "enrollmentId":grant.enrollment.to_string(),
        "digest":hex(grant.digest.as_bytes()), "revision":grant.revision,
        "status":match grant.status { crate::policy::GrantStatus::Active => "active", crate::policy::GrantStatus::Expired => "expired", crate::policy::GrantStatus::Revoked => "revoked" },
        "scope":scope,
        "consent":match grant.spec.consent { crate::Consent::Automatic => "automatic", crate::Consent::Confirm => "confirm" },
        "privateNetwork":grant.spec.private_network, "persistent":grant.spec.persistent,
        "maxLifetimeSeconds":grant.spec.max_lifetime, "quota":grant.spec.quota,
        "createdAt":grant.created_at, "expiresAt":grant.spec.expires_at
    })
}

fn render_route_request(request: &crate::policy::RouteRequestView) -> Value {
    let public = match &request.public {
        crate::policy::PublicBinding::Http(hostname) => {
            json!({"protocol":"http","hostname":hostname.as_str()})
        }
        crate::policy::PublicBinding::Tcp(port) => json!({"protocol":"tcp","port":port.get()}),
        crate::policy::PublicBinding::Udp(port) => json!({"protocol":"udp","port":port.get()}),
    };
    let destination = match &request.destination {
        crate::policy::Destination::Http(address) => json!({
            "scheme":"http","address":address.ip().to_string(),"port":address.port()
        }),
        crate::policy::Destination::Https {
            address,
            server_name,
            trust_root,
        } => json!({
            "scheme":"https","address":address.ip().to_string(),"port":address.port(),
            "serverName":server_name.as_str(),"trustRootSha256":hex(&trust_root.0)
        }),
        crate::policy::Destination::Tcp(address) => json!({
            "scheme":"tcp","address":address.ip().to_string(),"port":address.port()
        }),
        crate::policy::Destination::Udp(address) => json!({
            "scheme":"udp","address":address.ip().to_string(),"port":address.port()
        }),
    };
    json!({
        "id":request.id.to_string(), "digest":hex(request.digest.as_bytes()),
        "enrollmentId":request.enrollment.to_string(), "grantId":request.grant.to_string(),
        "operationId":request.operation.to_string(), "policyRevision":request.policy_revision,
        "public":public, "destination":destination,
        "privateNetwork":request.private_network, "persistent":request.persistent,
        "lifetimeSeconds":request.lifetime,
        "status":match request.status {
            crate::policy::RequestStatus::Awaiting => "awaiting",
            crate::policy::RequestStatus::Denied => "denied",
            crate::policy::RequestStatus::Approved => "approved",
            crate::policy::RequestStatus::Expired => "expired",
            crate::policy::RequestStatus::Revoked => "revoked",
            crate::policy::RequestStatus::Released => "released",
        },
        "createdAt":request.created_at, "confirmBy":request.confirm_by,
        "expiresAt":request.expires_at
    })
}

fn create_grant(
    authority: &OwnerAuthority,
    store: &mut Store,
    session: &WriteSession,
    enrollment: &EnrollmentId,
    input: CreateGrantInput,
    reserved: &Reserved,
    now: u64,
) -> Output {
    let Some(spec) = grant_spec(&input) else {
        return invalid();
    };
    let Some(proof) = input.authorization else {
        return invalid();
    };
    if proof.verifier != "passkey" || proof.action != "grant.change" {
        return invalid();
    }
    let (Some(ceremony), Some(subject), Some(assertion)) = (
        CeremonyId::parse(&proof.ceremony),
        decode::<32>(&proof.subject).map(ObjectDigest),
        owner::decode_assertion(proof.assertion),
    ) else {
        return invalid();
    };
    let expected_subject = spec.creation_digest(enrollment);
    if subject != expected_subject {
        return error(403, "wrong-purpose");
    }
    let command = match authority.finish_command(store, session, &ceremony, &assertion, now) {
        Ok(command) => command,
        Err(e) => return owner::owner_status(e),
    };
    if command.action() != OwnerAction::ChangeGrant
        || command.subject() != &subject
        || command.expected_revision() != proof.expected_revision
    {
        return error(403, "wrong-purpose");
    }
    grant_result(
        store.create_grant(command, enrollment, &spec, reserved, now, &mut OsEntropy),
        201,
    )
}

fn grant_result(result: Result<crate::policy::GrantView, PolicyError>, code: u16) -> Output {
    match result {
        Ok(grant) => reply(code, render_grant(&grant)),
        Err(PolicyError::NotFound) => error(404, "not-found"),
        Err(PolicyError::Expired) => error(410, "expired"),
        Err(
            PolicyError::StaleRevision
            | PolicyError::AlreadyActive
            | PolicyError::Revoked
            | PolicyError::NotActive
            | PolicyError::ClockJump,
        ) => error(409, "conflict"),
        Err(PolicyError::WrongAction | PolicyError::WrongSubject | PolicyError::SignerRevoked) => {
            error(403, "unauthorized")
        }
        Err(
            PolicyError::InvalidName
            | PolicyError::InvalidPorts
            | PolicyError::InvalidLifetime
            | PolicyError::InvalidQuota
            | PolicyError::Reserved
            | PolicyError::OutsideZone
            | PolicyError::Overlap
            | PolicyError::GrantLimit,
        ) => error(422, "policy-denied"),
        Err(_) => internal(),
    }
}

fn initial_grants(inputs: &[CreateGrantInput]) -> Option<Vec<GrantSpec>> {
    if inputs.len() > crate::policy::MAX_INITIAL_GRANTS {
        return None;
    }
    inputs
        .iter()
        .map(|input| {
            if input.authorization.is_some() {
                return None;
            }
            grant_spec(input)
        })
        .collect()
}

fn render_suggestions(
    websocket_hosts: &std::collections::BTreeSet<String>,
    tcp: &crate::config::PortExposure,
    udp: &crate::config::PortExposure,
    trusted_http_zone: Option<&Hostname>,
) -> Value {
    let limit = crate::policy::MAX_INITIAL_GRANTS;
    let ports = |policy: &crate::config::PortExposure| match policy {
        crate::config::PortExposure::Public(set) => (
            set.iter().copied().take(limit).collect::<Vec<_>>(),
            set.len() > limit,
        ),
        _ => (Vec::new(), false),
    };
    let (tcp, tcp_truncated) = ports(tcp);
    let (udp, udp_truncated) = ports(udp);
    json!({
        "http":websocket_hosts.iter().take(limit).collect::<Vec<_>>(),
        "tcp":tcp,
        "udp":udp,
        "trustedHttpZone":trusted_http_zone.map(Hostname::as_str),
        "truncated":websocket_hosts.len() > limit || tcp_truncated || udp_truncated,
    })
}

fn command(
    authority: &OwnerAuthority,
    store: &mut Store,
    session: &WriteSession,
    path: &str,
    input: Command,
    reserved: &Reserved,
    now: u64,
) -> Output {
    let Some(
        action @ (OwnerAction::ApproveEnrollment
        | OwnerAction::RevokeEnrollment
        | OwnerAction::ChangeGrant
        | OwnerAction::ConfirmRequest
        | OwnerAction::DenyRequest),
    ) = OwnerAction::parse(&input.action)
    else {
        return invalid();
    };
    let Some(subject) = decode::<32>(&input.subject).map(ObjectDigest) else {
        return invalid();
    };
    if input.verifier != "passkey" {
        return invalid();
    }
    if (input.extend_access || !input.initial_grants.is_empty() || input.trusted_http.is_some())
        && (path == START || action != OwnerAction::ApproveEnrollment)
    {
        return invalid();
    }
    if input.extend_access && input.initial_grants.is_empty() && input.trusted_http.is_none() {
        return invalid();
    }
    let Some(grants) = initial_grants(&input.initial_grants) else {
        return invalid();
    };
    let trusted_http = match &input.trusted_http {
        Some(input) => {
            let Some(terms) = input.terms() else {
                return invalid();
            };
            Some(terms)
        }
        None => None,
    };
    if path == START {
        if input.ceremony.is_some() || input.assertion.is_some() {
            return invalid();
        }
        return match authority.begin_command(
            store,
            session,
            action,
            subject,
            input.expected_revision,
            now,
            &mut OsEntropy,
        ) {
            Ok(options) => reply(
                200,
                json!({"options":owner::request_options_json(&options),"scope":{"purpose":"command","action":input.action,"subject":input.subject,"expectedRevision":input.expected_revision}}),
            ),
            Err(e) => owner::owner_status(e),
        };
    }
    enum Target {
        Grant(crate::policy::GrantId),
        Enrollment(EnrollmentId),
        Request(crate::policy::RequestId),
    }
    let target = match action {
        OwnerAction::ChangeGrant => path
            .strip_prefix("/api/v1/owner/grants/")
            .and_then(|s| s.strip_suffix("/revoke"))
            .and_then(crate::policy::GrantId::parse)
            .map(Target::Grant),
        OwnerAction::ConfirmRequest | OwnerAction::DenyRequest => {
            let suffix = if action == OwnerAction::ConfirmRequest {
                "/confirm"
            } else {
                "/deny"
            };
            path.strip_prefix("/api/v1/owner/route-requests/")
                .and_then(|s| s.strip_suffix(suffix))
                .and_then(crate::policy::RequestId::parse)
                .map(Target::Request)
        }
        OwnerAction::ApproveEnrollment | OwnerAction::RevokeEnrollment => {
            let suffix = if action == OwnerAction::ApproveEnrollment {
                "/approve"
            } else {
                "/revoke"
            };
            path.strip_prefix("/api/v1/owner/enrollments/")
                .and_then(|s| s.strip_suffix(suffix))
                .and_then(EnrollmentId::parse)
                .map(Target::Enrollment)
        }
        _ => None,
    };
    let Some(target) = target else {
        return invalid();
    };
    let (Some(ceremony), Some(assertion)) = (
        input.ceremony.as_deref().and_then(CeremonyId::parse),
        input.assertion.and_then(owner::decode_assertion),
    ) else {
        return invalid();
    };
    let proof = match authority.finish_command(store, session, &ceremony, &assertion, now) {
        Ok(proof) => proof,
        Err(e) => return owner::owner_status(e),
    };
    if proof.action() != action
        || proof.subject() != &subject
        || proof.expected_revision() != input.expected_revision
    {
        return error(403, "wrong-purpose");
    }
    let id = match target {
        Target::Grant(id) => {
            let result = store.revoke_grant(proof, &id, now);
            if result.is_ok() {
                super::record(super::Event::GrantRevoked);
            }
            return grant_result(result, 200);
        }
        Target::Request(id) => {
            return if action == OwnerAction::ConfirmRequest {
                match store.confirm_route(proof, &id, now) {
                    Ok(decision) => reply(
                        200,
                        json!({
                            "version":decision.version(), "requestId":decision.request().to_string(),
                            "status":"authorized", "policyRevision":decision.policy_revision(),
                            "expiresAt":decision.expires_at()
                        }),
                    ),
                    Err(error) => policy_error(error),
                }
            } else {
                match store.deny_route(proof, &id, now) {
                    Ok(request) => reply(200, render_route_request(&request)),
                    Err(error) => policy_error(error),
                }
            };
        }
        Target::Enrollment(id) => id,
    };
    let result = if let Some(terms) = trusted_http {
        store.approve_trusted_http(
            proof,
            &id,
            &grants,
            &terms,
            input.extend_access,
            reserved,
            now,
            &mut OsEntropy,
        )
    } else if input.extend_access {
        store.extend_device_access(proof, &id, &grants, reserved, now, &mut OsEntropy)
    } else if action == OwnerAction::ApproveEnrollment {
        store.approve_device_with_grants(proof, &id, &grants, reserved, now, &mut OsEntropy)
    } else {
        store
            .revoke_device(proof, &id, now)
            .inspect(|_| super::record(super::Event::DeviceRevoked))
    };
    match result {
        Ok(revision) => reply(200, json!({"revision":revision})),
        Err(PolicyError::NotFound) => error(404, "not-found"),
        Err(PolicyError::Expired) => error(410, "expired"),
        Err(PolicyError::SignerRevoked | PolicyError::WrongSubject | PolicyError::WrongAction) => {
            error(403, "unauthorized")
        }
        Err(
            PolicyError::InvalidName
            | PolicyError::InvalidPorts
            | PolicyError::InvalidLifetime
            | PolicyError::InvalidQuota
            | PolicyError::Reserved
            | PolicyError::OutsideZone
            | PolicyError::PrivateNetworkNotGranted
            | PolicyError::GrantLimit,
        ) => error(422, "policy-denied"),
        Err(
            PolicyError::Overlap
            | PolicyError::StaleRevision
            | PolicyError::AlreadyActive
            | PolicyError::NotActive
            | PolicyError::Revoked,
        ) => error(409, "conflict"),
        Err(_) => internal(),
    }
}

fn policy_error(failure: PolicyError) -> Output {
    match failure {
        PolicyError::NotFound => error(404, "not-found"),
        PolicyError::Expired => error(410, "expired"),
        PolicyError::WrongAction | PolicyError::WrongSubject | PolicyError::SignerRevoked => {
            error(403, "unauthorized")
        }
        PolicyError::StaleRevision
        | PolicyError::AlreadyDecided
        | PolicyError::Revoked
        | PolicyError::NotActive
        | PolicyError::ClockJump => error(409, "conflict"),
        _ => internal(),
    }
}

fn rotated(mut result: Output, token: Option<SessionToken>, remaining: u64) -> Output {
    if let Some(token) = token {
        result.headers_mut().insert(
            header::SET_COOKIE,
            session_cookie(&token, remaining).parse().unwrap(),
        );
    }
    result
}

pub(super) async fn handle(site: &Management, req: Request<Incoming>) -> Output {
    let Some(cookie) = owner::cookie_token(&req) else {
        return error(401, "unauthorized");
    };
    let path = req.uri().path().to_owned();
    let query_text = req.uri().query().map(str::to_owned);
    let route_list =
        path.starts_with("/api/v1/owner/enrollments/") && path.ends_with("/route-requests");
    let query = if route_list {
        None
    } else {
        let Some(query) = Query::parse(req.uri().query()) else {
            return invalid();
        };
        Some(query)
    };
    let allows_query = req.method() == Method::GET && (path == LIST || route_list);
    if req.uri().query().is_some() && !allows_query {
        return invalid();
    }
    let write = if req.method() == Method::POST {
        if !owner::json_body(&req) {
            return invalid();
        }
        let Some(origin) = owner::has_single_header(&req, header::ORIGIN).map(str::to_owned) else {
            return error(403, "wrong-origin");
        };
        let Some(csrf) =
            owner::has_single_header(&req, header::HeaderName::from_static("x-bunny-hole-csrf"))
                .map(str::to_owned)
        else {
            return error(403, "csrf");
        };
        let Ok(body) = Limited::new(req.into_body(), 32768).collect().await else {
            return invalid();
        };
        let body = body.to_bytes();
        let input = if path.ends_with("/grants") {
            serde_json::from_slice::<CreateGrantInput>(&body)
                .ok()
                .map(WriteInput::CreateGrant)
        } else {
            serde_json::from_slice::<Command>(&body)
                .ok()
                .map(WriteInput::Command)
        };
        let Some(input) = input else { return invalid() };
        Some((origin, csrf, input))
    } else if req.method() == Method::GET && owner::no_body(&req) {
        None
    } else {
        return invalid();
    };

    let authority = site.owner.clone();
    let activity = site.activity.clone();
    let registry = site.application.clone();
    let reserved = site.reserved.clone();
    let suggestions = if path == LIST {
        render_suggestions(
            &site.websocket_hosts,
            &site.tcp_exposure,
            &site.udp_exposure,
            reserved.trusted_http_zone(),
        )
    } else {
        Value::Null
    };
    let pages: Arc<Mutex<Pages>> = site.pages.clone();
    let route_pages: Arc<Mutex<RoutePages>> = site.route_pages.clone();
    site.database
        .run(move |store| {
            let Ok(clock) = SystemTime::now().duration_since(UNIX_EPOCH) else {
                return internal();
            };
            let now = clock.as_secs();

            if let Some((origin, csrf, input)) = write {
                let checked = match authority.authenticate_write(
                    store,
                    Some(&cookie),
                    Some(&csrf),
                    Some(&origin),
                    now,
                    &mut OsEntropy,
                ) {
                    Ok(c) => c,
                    Err(e) => return owner::owner_status(e),
                };
                let output = match input {
                    WriteInput::Command(input) => command(
                        &authority,
                        store,
                        &checked.session,
                        &path,
                        input,
                        &reserved,
                        now,
                    ),
                    WriteInput::CreateGrant(input) => {
                        let Some(id) = path
                            .strip_prefix("/api/v1/owner/enrollments/")
                            .and_then(|s| s.strip_suffix("/grants"))
                            .and_then(EnrollmentId::parse)
                        else {
                            return invalid();
                        };
                        create_grant(
                            &authority,
                            store,
                            &checked.session,
                            &id,
                            input,
                            &reserved,
                            now,
                        )
                    }
                };
                return rotated(
                    output,
                    checked.rotated,
                    checked.session.expires_at().saturating_sub(now),
                );
            }
            let checked = match authority.authenticate(store, Some(&cookie), now, &mut OsEntropy) {
                Ok(c) => c,
                Err(e) => return owner::owner_status(e),
            };
            let output = if path == "/api/v1/owner/overview" {
                overview(
                    store,
                    &authority,
                    &checked.session,
                    &activity,
                    &registry,
                    now,
                )
            } else if path == LIST {
                match pages.lock() {
                    Ok(mut pages) => {
                        pages.page(query.expect("enrollment list query"), &suggestions, || {
                            store
                                .dashboard_enrollments(&checked.session, now, ITEMS + 1)
                                .ok()
                                .and_then(|items| device_summaries(store, &items, now))
                        })
                    }
                    Err(_) => internal(),
                }
            } else if route_list {
                let Some(route_query) = RouteQuery::parse(query_text.as_deref()) else {
                    return invalid();
                };
                let Some(id) = path
                    .strip_prefix("/api/v1/owner/enrollments/")
                    .and_then(|s| s.strip_suffix("/route-requests"))
                    .and_then(EnrollmentId::parse)
                else {
                    return invalid();
                };
                match store.dashboard_enrollment(&checked.session, &id, now) {
                    Err(crate::store::EnrollmentError::NotFound) => error(404, "not-found"),
                    Err(_) => internal(),
                    Ok(_) => match route_pages.lock() {
                        Ok(mut pages) => pages.page(&id, route_query, || {
                            store
                                .dashboard_route_requests(&checked.session, &id, now)
                                .ok()
                                .map(|items| items.iter().map(render_route_request).collect())
                        }),
                        Err(_) => internal(),
                    },
                }
            } else if let Some(id) = path
                .strip_prefix("/api/v1/owner/enrollments/")
                .and_then(|s| s.strip_suffix("/grants"))
                .and_then(EnrollmentId::parse)
            {
                match store.dashboard_grants(&checked.session, &id, now) {
                    Ok(grants) => {
                        reply(200, Value::Array(grants.iter().map(render_grant).collect()))
                    }
                    Err(PolicyError::NotFound) => error(404, "not-found"),
                    Err(_) => internal(),
                }
            } else if let Some(id) = path
                .strip_prefix("/api/v1/owner/enrollments/")
                .and_then(EnrollmentId::parse)
            {
                match store.dashboard_enrollment(&checked.session, &id, now) {
                    Ok(item) => reply(200, render(&item)),
                    Err(crate::store::EnrollmentError::NotFound) => error(404, "not-found"),
                    Err(_) => internal(),
                }
            } else {
                error(404, "not-found")
            };
            rotated(
                output,
                checked.rotated,
                checked.session.expires_at().saturating_sub(now),
            )
        })
        .await
}

/// Only the worker holds a strong entry. Neither dashboard reads nor durable
/// reservations can keep a listener or a session alive.
#[derive(Default)]
pub(super) struct Activity(
    Mutex<std::collections::HashMap<crate::policy::RequestId, std::sync::Weak<Worker>>>,
);

pub(super) struct Worker {
    session: std::sync::Weak<crate::session::SessionHandle>,
    cancel: crate::quic::CancelToken,
    deadline: tokio::sync::watch::Receiver<tokio::time::Instant>,
    until: u64,
}

impl Activity {
    pub(super) fn track(
        &self,
        auth: &crate::policy::Authorization,
        session: &Arc<crate::session::SessionHandle>,
        cancel: &crate::quic::CancelToken,
        deadline: tokio::sync::watch::Receiver<tokio::time::Instant>,
    ) -> Arc<Worker> {
        let worker = Arc::new(Worker {
            session: Arc::downgrade(session),
            cancel: cancel.clone(),
            deadline,
            until: auth.expires_at(),
        });
        if let Ok(mut map) = self.0.lock() {
            map.retain(|_, entry| entry.strong_count() > 0);
            map.insert(*auth.request(), Arc::downgrade(&worker));
        }
        worker
    }

    pub(super) fn serving(
        &self,
        request: crate::policy::RequestId,
        generation: Option<u64>,
        now: u64,
    ) -> bool {
        let Some(worker) = self
            .0
            .lock()
            .ok()
            .and_then(|map| map.get(&request)?.upgrade())
        else {
            return false;
        };
        !worker.cancel.is_cancelled()
            && now < worker.until
            && tokio::time::Instant::now() < *worker.deadline.borrow()
            && worker.session.upgrade().is_some_and(|session| {
                session.is_current() && Some(session.generation().get()) == generation
            })
    }
}

/// Reservations are durable state. A ready row alone never proves live dispatch.
// Count only live permissions and actionable requests in the authenticated
// enrollment snapshot. Never include a destination or grant terms in this list.
fn device_summaries(
    store: &Store,
    items: &[crate::store::EnrollmentView],
    now: u64,
) -> Option<Vec<Value>> {
    let now = i64::try_from(now).ok()?;
    let mut statement = store
        .reader()
        .prepare(
            "SELECT g.enrollment, COUNT(DISTINCT g.id), COUNT(r.id)
         FROM grants g LEFT JOIN route_requests r
           ON r.grant_id = g.id AND r.enrollment = g.enrollment
           AND r.status = 'awaiting' AND r.confirm_by > ?1 AND r.expires_at > ?1
         WHERE g.status = 'active' AND g.expires_at > ?1
         GROUP BY g.enrollment",
        )
        .ok()?;
    let mut counts = std::collections::HashMap::new();
    let mut rows = statement.query([now]).ok()?;
    while let Some(row) = rows.next().ok()? {
        let id = row.get::<_, [u8; 16]>(0).ok()?;
        counts.insert(id, (row.get::<_, u32>(1).ok()?, row.get::<_, u32>(2).ok()?));
    }
    Some(
        items
            .iter()
            .map(|item| {
                let mut view = render(item);
                if item.status == crate::store::EnrollmentStatus::Active {
                    let (grants, pending) =
                        counts.get(item.id.as_bytes()).copied().unwrap_or_default();
                    view["activeGrants"] = json!(grants);
                    view["pendingRequests"] = json!(pending);
                }
                view
            })
            .collect(),
    )
}

fn overview(
    store: &Store,
    authority: &OwnerAuthority,
    session: &crate::owner::ReadSession,
    activity: &Activity,
    registry: &super::application::Registry,
    now: u64,
) -> Output {
    let Ok(audit) = authority.audit_log(store, session, 20) else {
        return internal();
    };
    let events: Vec<_> = audit
        .into_iter()
        .map(|record| {
            json!({
                "at":record.at,"event":record.event,"action":record.action
            })
        })
        .collect();
    let Ok(mut statement) = store.reader().prepare(
        "SELECT protocol,hostname,public_port,persistent,state,request,session_generation,lease_expires_at FROM route_reservations
         ORDER BY persistent DESC,request LIMIT 101",
    ) else {
        return internal();
    };
    let Ok(rows)=statement.query_map([],|row|{
        let protocol:String=row.get(0)?;
        let hostname:Option<String>=row.get(1)?;
        let port:Option<u16>=row.get(2)?;
        let persistent:bool=row.get(3)?;
        let state:String=row.get(4)?;
        let request = crate::policy::RequestId::from_bytes(row.get(5)?);
        let expiry = row.get::<_, Option<i64>>(7)?.and_then(|n| u64::try_from(n).ok());
        let generation = row.get::<_, Option<i64>>(6)?.and_then(|n| u64::try_from(n).ok());
        let serving = state == "ready" && (persistent || expiry.is_some_and(|until| now < until))
            && activity.serving(request, generation, now);
        let (state,serving) = match hostname.as_deref().filter(|_|serving).and_then(|name|registry.publication(name)) {
            Some(crate::client::commands::Publication::Pending)=>("provisioning",false),
            Some(crate::client::commands::Publication::Blocked)=>("failed",false),
            None=>(state.as_str(),serving),
        };
        Ok(json!({"protocol":protocol,"hostname":hostname,"port":port,"persistent":persistent,"state":state,"serving":serving}))
    }) else {return internal()};
    let Ok(mut items) = rows.collect::<Result<Vec<_>, _>>() else {
        return internal();
    };
    let truncated = items.len() > 100;
    items.truncate(100);
    reply(
        200,
        json!({"reservations":items,"truncated":truncated,"events":events}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[test]
    fn enrollment_suggestions_report_each_truncated_list() {
        use crate::config::PortExposure;

        let limit = crate::policy::MAX_INITIAL_GRANTS;
        let hosts = |count| (0..count).map(|n| format!("app{n}.example.com")).collect();
        let ports = |count| PortExposure::Public((31000..).take(count).collect());

        assert_eq!(
            render_suggestions(&hosts(limit), &ports(limit), &ports(limit), None)["truncated"],
            false
        );
        for (http, tcp, udp, kind) in [
            (limit + 1, limit, limit, "http"),
            (limit, limit + 1, limit, "tcp"),
            (limit, limit, limit + 1, "udp"),
        ] {
            let suggestions = render_suggestions(&hosts(http), &ports(tcp), &ports(udp), None);
            assert_eq!(suggestions["truncated"], true);
            assert_eq!(suggestions[kind].as_array().unwrap().len(), limit);
        }
    }

    #[test]
    fn enrollment_permission_input_is_bounded_and_strict() {
        let grant = json!({"scope":{"protocol":"tcp","ports":{"first":31001,"last":31001}},
            "consent":"automatic","privateNetwork":false,"persistent":true,
            "maxLifetimeSeconds":3600,"quota":1,"expiresAt":1800000000});
        let parse = |values: Vec<Value>| {
            let input: Command = serde_json::from_value(json!({"verifier":"passkey",
                "action":"enrollment.approve","subject":"00","expectedRevision":0,
                "initialGrants":values}))
            .ok()?;
            initial_grants(&input.initial_grants)
        };
        let parsed = parse(vec![grant.clone()]).unwrap();
        assert_eq!(
            parsed[0].scope,
            GrantScope::Tcp(PortRange::new(31001, 31001).unwrap())
        );
        assert!(parsed[0].persistent);
        assert!(parse(vec![grant.clone(); 17]).is_none());
        let mut bad = grant;
        bad["permission"] = json!("all");
        assert!(parse(vec![bad]).is_none());
    }

    #[tokio::test]
    async fn snapshots_are_immutable_query_bound_and_single_use() {
        let mut pages = Pages::default();
        for bad in [
            "limit=0",
            "limit=101",
            "limit=1&limit=2",
            "status=bogus",
            "pageToken=guess",
            "limit=2&extra=1",
        ] {
            assert!(Query::parse(Some(bad)).is_none());
        }
        let query = Query::parse(Some("limit=1&status=active")).unwrap();
        let reply = pages.page(query, &Value::Null, || {
            Some(vec![
                json!({"id":1,"status":"active"}),
                json!({"id":2,"status":"active"}),
            ])
        });
        let first: Value =
            serde_json::from_slice(&reply.into_body().collect().await.unwrap().to_bytes()).unwrap();
        let token = first["nextPageToken"].as_str().unwrap();
        let query = |filter: &str| {
            Query::parse(Some(&format!("pageToken={token}&status={filter}"))).unwrap()
        };
        assert_eq!(
            pages
                .page(query("pending"), &Value::Null, || panic!())
                .status(),
            400
        );
        let reply = pages.page(query("active"), &Value::Null, || panic!());
        let next: Value =
            serde_json::from_slice(&reply.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(first["snapshot"], next["snapshot"]);
        assert_eq!(next["items"][0]["id"], 2);
        assert!(next["nextPageToken"].is_null());
        assert_eq!(
            pages
                .page(query("active"), &Value::Null, || panic!())
                .status(),
            400
        );
    }
}
