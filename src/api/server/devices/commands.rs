use super::serialize::{render_grant, render_route_request};
use super::{Output, START, internal, invalid, policy_error};
use crate::api::server::enrollment::{decode, error, reply};
use crate::api::server::owner;
use crate::{
    identity::{EnrollmentId, OsEntropy},
    owner::{CeremonyId, ObjectDigest, OwnerAction, OwnerAuthority, WriteSession},
    policy::{GrantScope, GrantSpec, Hostname, PolicyError, PortRange, Reserved, TrustedHttpSpec},
    store::Store,
};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Command {
    verifier: String,
    action: String,
    subject: String,
    expected_revision: u64,
    ceremony: Option<String>,
    assertion: Option<owner::AssertionInput>,
    #[serde(default)]
    pub(super) initial_grants: Vec<CreateGrantInput>,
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
pub(super) struct CreateGrantInput {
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

pub(super) enum WriteInput {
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

pub(super) fn create_grant(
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

pub(super) fn initial_grants(inputs: &[CreateGrantInput]) -> Option<Vec<GrantSpec>> {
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

pub(super) fn command(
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
        | OwnerAction::DenyRequest
        | OwnerAction::RegisterPasskey
        | OwnerAction::RemovePasskey),
    ) = OwnerAction::parse(&input.action)
    else {
        return invalid();
    };
    if path != START
        && matches!(
            action,
            OwnerAction::RegisterPasskey | OwnerAction::RemovePasskey
        )
    {
        return invalid();
    }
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
                crate::api::server::record(crate::api::server::Event::GrantRevoked);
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
            .inspect(|_| crate::api::server::record(crate::api::server::Event::DeviceRevoked))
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
