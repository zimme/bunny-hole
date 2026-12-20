//! HTTP adapter for owner passkey sign-in and session logout.

use super::Management;
use crate::{
    api::{Admission, Purpose},
    identity::{OfflineOwnerProof, OsEntropy, hex},
    owner::{Assertion, CeremonyId, OwnerError, clear_session_cookie},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    net::IpAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::timeout;

const MAX_BODY: usize = 32_768;
const BODY_DEADLINE: Duration = Duration::from_secs(5);

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct FinishInput {
    ceremony: String,
    assertion: AssertionInput,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct AssertionInput {
    pub(super) credential_id: String,
    #[serde(rename = "clientDataJSON")]
    pub(super) client_data_json: String,
    pub(super) authenticator_data: String,
    pub(super) signature: String,
    pub(super) user_handle: Option<String>,
}

fn reply(status: StatusCode, body: Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(body.to_string().into()))
        .unwrap()
}

fn error(status: StatusCode, code: &str) -> Response<Full<Bytes>> {
    let mut id = [0; 16];
    let request_id = if getrandom::fill(&mut id).is_ok() {
        hex(&id)
    } else {
        "00000000000000000000000000000000".to_owned()
    };
    reply(
        status,
        json!({"error":{"code":code,"requestId":request_id}}),
    )
}

pub(super) fn has_single_header(req: &Request<Incoming>, name: header::HeaderName) -> Option<&str> {
    let mut values = req.headers().get_all(name).iter();
    let first = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(first)
}

pub(super) fn no_body(req: &Request<Incoming>) -> bool {
    !req.headers().contains_key(header::TRANSFER_ENCODING)
        && !req.headers().contains_key(header::CONTENT_ENCODING)
        && (!req.headers().contains_key(header::CONTENT_LENGTH)
            || has_single_header(req, header::CONTENT_LENGTH) == Some("0"))
}

pub(super) fn json_body(req: &Request<Incoming>) -> bool {
    has_single_header(req, header::CONTENT_TYPE) == Some("application/json")
        && !req.headers().contains_key(header::CONTENT_ENCODING)
        && !req.headers().contains_key(header::TRANSFER_ENCODING)
        && has_single_header(req, header::CONTENT_LENGTH)
            .and_then(|length| length.parse::<usize>().ok())
            .is_some_and(|length| length <= MAX_BODY)
}

fn now() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn decode(text: &str, max: usize) -> Option<Vec<u8>> {
    if text.len() > max {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
    // Require canonical, unpadded base64url and bound decoded values before passing
    // them to the WebAuthn verifier.
    (URL_SAFE_NO_PAD.encode(&bytes) == text).then_some(bytes)
}

pub(super) fn decode_assertion(input: AssertionInput) -> Option<Assertion> {
    let credential_id = decode(&input.credential_id, 1364)?;
    let client_data_json = decode(&input.client_data_json, 5464)?;
    let authenticator_data = decode(&input.authenticator_data, 5464)?;
    let signature = decode(&input.signature, 172)?;
    let user_handle = match input.user_handle {
        Some(value) => Some(decode(&value, 172)?),
        None => None,
    };
    if !(16..=1023).contains(&credential_id.len())
        || client_data_json.is_empty()
        || client_data_json.len() > 4096
        || authenticator_data.is_empty()
        || authenticator_data.len() > 4096
        || signature.is_empty()
        || signature.len() > 128
        || user_handle.as_ref().is_some_and(|v| v.len() > 128)
    {
        return None;
    }
    Some(Assertion {
        credential_id,
        client_data_json,
        authenticator_data,
        signature,
        user_handle,
    })
}

fn admission(
    site: &Management,
    purpose: Purpose,
    peer: IpAddr,
) -> Result<(), Response<Full<Bytes>>> {
    let now_ms = site.started.elapsed().as_millis() as u64;
    match site
        .limiter
        .lock()
        .map(|mut l| l.admit(purpose, peer, now_ms))
    {
        Ok(Admission::Allowed) => Ok(()),
        Ok(Admission::Limited) => Err(error(StatusCode::TOO_MANY_REQUESTS, "rate-limited")),
        Err(_) => Err(error(StatusCode::INTERNAL_SERVER_ERROR, "internal")),
    }
}

pub(super) fn owner_status(err: OwnerError) -> Response<Full<Bytes>> {
    match err {
        OwnerError::Busy => error(StatusCode::SERVICE_UNAVAILABLE, "busy"),
        OwnerError::MissingOrigin => error(StatusCode::FORBIDDEN, "wrong-origin"),
        OwnerError::WrongOrigin => error(StatusCode::FORBIDDEN, "wrong-origin"),
        OwnerError::Csrf => error(StatusCode::FORBIDDEN, "csrf"),
        OwnerError::NoSession => error(StatusCode::UNAUTHORIZED, "unauthorized"),
        OwnerError::UnknownCeremony => error(StatusCode::UNAUTHORIZED, "unknown-ceremony"),
        OwnerError::WrongPurpose => error(StatusCode::UNAUTHORIZED, "wrong-purpose"),
        OwnerError::BadProof
        | OwnerError::WrongChallenge
        | OwnerError::BadSignature
        | OwnerError::CounterRegression
        | OwnerError::UnknownCredential
        | OwnerError::RevokedCredential
        | OwnerError::WrongUser
        | OwnerError::CrossOrigin
        | OwnerError::WrongRpId
        | OwnerError::UserPresence
        | OwnerError::UserVerification => error(StatusCode::UNAUTHORIZED, "bad-signature"),
        OwnerError::Malformed => error(StatusCode::BAD_REQUEST, "invalid-request"),
        _ => error(StatusCode::INTERNAL_SERVER_ERROR, "internal"),
    }
}

const RESUME_COOKIE: &str = "__Host-bunny-hole-resume";

fn resume_cookie(token: &str, seconds: u64) -> String {
    format!("{RESUME_COOKIE}={token}; Path=/; Max-Age={seconds}; Secure; HttpOnly; SameSite=Strict")
}

pub(super) fn cookie_token(req: &Request<Incoming>) -> Option<String> {
    named_cookie(req, crate::owner::SESSION_COOKIE)
}

fn named_cookie(req: &Request<Incoming>, expected: &str) -> Option<String> {
    let mut found = None;
    for header in req.headers().get_all(header::COOKIE).iter() {
        let value = header.to_str().ok()?;
        for field in value.split(';') {
            let (name, value) = field.trim().split_once('=')?;
            if name == expected {
                if found.is_some() {
                    return None;
                }
                found = Some(value.to_owned());
            }
        }
    }
    found
}

pub(super) fn request_options_json(options: &crate::owner::RequestOptions) -> Value {
    let allow: Vec<String> = options
        .allow_credentials
        .iter()
        .map(|id| URL_SAFE_NO_PAD.encode(id))
        .collect();
    json!({
        "verifier":"passkey", "ceremony":options.ceremony.to_string(),
        "challenge":URL_SAFE_NO_PAD.encode(options.challenge), "rpId":options.rp_id,
        "allowCredentials":allow, "timeoutMs":options.timeout_ms, "expiresAt":options.expires_at
    })
}

pub(super) async fn handle(
    site: &Management,
    peer: IpAddr,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let path = req.uri().path();
    if req.uri().query().is_some() || req.uri().authority().is_some() {
        return error(StatusCode::NOT_FOUND, "not-found");
    }
    if req.method() == Method::POST && path.starts_with("/api/v1/owner/passkeys/") {
        return first_passkey(site, peer, req).await;
    }
    if req.method() == Method::POST && path == "/api/v1/owner/sign-in/challenges" {
        if let Err(r) = admission(site, Purpose::OwnerCeremonyStart, peer) {
            return r;
        }
        if !no_body(&req) {
            return error(StatusCode::BAD_REQUEST, "invalid-request");
        }
        let Some(origin) = has_single_header(&req, header::ORIGIN) else {
            return error(StatusCode::FORBIDDEN, "wrong-origin");
        };
        if origin != site.owner.relying_party().origin() {
            return error(StatusCode::FORBIDDEN, "wrong-origin");
        }
        let Some(now) = now() else {
            return error(StatusCode::INTERNAL_SERVER_ERROR, "internal");
        };

        let authority = site.owner.clone();
        return site
            .database
            .run(move |store| {
                let options = match authority.begin_sign_in(store, now, &mut OsEntropy) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                reply(StatusCode::OK, request_options_json(&options))
            })
            .await;
    }
    if req.method() == Method::POST && path == "/api/v1/owner/sign-in/finish" {
        if let Err(r) = admission(site, Purpose::OwnerCeremonyFinish, peer) {
            return r;
        }
        let Some(origin) = has_single_header(&req, header::ORIGIN) else {
            return error(StatusCode::FORBIDDEN, "wrong-origin");
        };
        if origin != site.owner.relying_party().origin() {
            return error(StatusCode::FORBIDDEN, "wrong-origin");
        }
        if !json_body(&req) {
            return error(StatusCode::BAD_REQUEST, "invalid-request");
        }
        let body = match timeout(
            BODY_DEADLINE,
            Limited::new(req.into_body(), MAX_BODY).collect(),
        )
        .await
        {
            Ok(Ok(body)) => body.to_bytes(),
            _ => return error(StatusCode::BAD_REQUEST, "invalid-request"),
        };
        let Ok(input) = serde_json::from_slice::<FinishInput>(&body) else {
            return error(StatusCode::BAD_REQUEST, "invalid-request");
        };
        let (Some(ceremony), Some(assertion)) = (
            CeremonyId::parse(&input.ceremony),
            decode_assertion(input.assertion),
        ) else {
            return error(StatusCode::BAD_REQUEST, "invalid-request");
        };
        let Some(now) = now() else {
            return error(StatusCode::INTERNAL_SERVER_ERROR, "internal");
        };

        let authority = site.owner.clone();
        return site
            .database
            .run(move |store| {
                let session = match authority.finish_sign_in(
                    store,
                    &ceremony,
                    &assertion,
                    now,
                    &mut OsEntropy,
                ) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .header(header::CACHE_CONTROL, "no-store")
                    .header("Set-Cookie", session.cookie(now))
                    .header(
                        header::SET_COOKIE,
                        resume_cookie(
                            &session.csrf.expose(),
                            session.expires_at.saturating_sub(now),
                        ),
                    )
                    .header("X-Bunny-Hole-CSRF", session.csrf.expose())
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            })
            .await;
    }
    // Only the exact management origin may recover the in-memory CSRF
    // value. This does not grant write authority to a cookie-only request.
    if req.method() == Method::POST && path == "/api/v1/owner/sign-in/resume" {
        if !no_body(&req) {
            return error(StatusCode::BAD_REQUEST, "invalid-request");
        }
        let Some(origin) = has_single_header(&req, header::ORIGIN) else {
            return error(StatusCode::FORBIDDEN, "wrong-origin");
        };
        let (Some(cookie), Some(resume)) = (cookie_token(&req), named_cookie(&req, RESUME_COOKIE))
        else {
            return error(StatusCode::UNAUTHORIZED, "unauthorized");
        };
        let Some(now) = now() else {
            return error(StatusCode::INTERNAL_SERVER_ERROR, "internal");
        };
        let authority = site.owner.clone();
        let origin = origin.to_owned();
        return site
            .database
            .run(move |store| {
                let checked = match authority.authenticate_write(
                    store,
                    Some(&cookie),
                    Some(&resume),
                    Some(&origin),
                    now,
                    &mut OsEntropy,
                ) {
                    Ok(value) => value,
                    Err(err) => return owner_status(err),
                };
                let mut response = Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .header(header::CACHE_CONTROL, "no-store")
                    .header("X-Bunny-Hole-CSRF", resume);
                if let Some(token) = checked.rotated {
                    response = response.header(
                        header::SET_COOKIE,
                        crate::owner::session_cookie(
                            &token,
                            checked.session.expires_at().saturating_sub(now),
                        ),
                    );
                }
                response.body(Full::new(Bytes::new())).unwrap()
            })
            .await;
    }
    if req.method() == Method::DELETE && path == "/api/v1/owner/session" {
        let Some(origin) = has_single_header(&req, header::ORIGIN) else {
            return error(StatusCode::FORBIDDEN, "wrong-origin");
        };
        let Some(csrf) =
            has_single_header(&req, header::HeaderName::from_static("x-bunny-hole-csrf"))
        else {
            return error(StatusCode::FORBIDDEN, "wrong-origin");
        };
        if !no_body(&req) {
            return error(StatusCode::BAD_REQUEST, "invalid-request");
        }
        let cookie = cookie_token(&req);
        let origin = origin.to_owned();
        let csrf = csrf.to_owned();
        let Some(now) = now() else {
            return error(StatusCode::INTERNAL_SERVER_ERROR, "internal");
        };

        let authority = site.owner.clone();
        return site
            .database
            .run(move |store| {
                let authenticated = authority.authenticate_write(
                    store,
                    cookie.as_deref(),
                    Some(&csrf),
                    Some(&origin),
                    now,
                    &mut OsEntropy,
                );
                let session = match authenticated {
                    Ok(v) => v.session,
                    Err(e) => return owner_status(e),
                };
                if let Err(e) = authority.sign_out(store, session, now) {
                    return owner_status(e);
                }
                Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .header(header::CACHE_CONTROL, "no-store")
                    .header("Set-Cookie", clear_session_cookie())
                    .header(header::SET_COOKIE, resume_cookie("", 0))
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            })
            .await;
    }
    error(StatusCode::NOT_FOUND, "not-found")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedSetup {
    ceremony: String,
    signature: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct NewPasskey {
    ceremony: String,
    credential_id: String,
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    attestation_object: String,
}

enum Setup {
    Start,
    Verify(CeremonyId, OfflineOwnerProof),
    Finish(CeremonyId, crate::owner::Attestation),
}

/// Registration is available only on a fresh credential set. No recovery,
/// credential removal or rotation can be authorized through this endpoint.
async fn first_passkey(
    site: &Management,
    peer: IpAddr,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    use super::enrollment::{error as reject, reply as answer};
    use crate::owner::OwnerAction;
    if has_single_header(&req, header::ORIGIN) != Some(site.owner.relying_party().origin()) {
        return reject(403, "wrong-origin");
    }
    let invalid = || reject(400, "invalid-request");
    let path = req.uri().path();
    let action = match path {
        "/api/v1/owner/passkeys/challenges" if no_body(&req) => {
            if let Err(r) = admission(site, Purpose::OwnerCeremonyStart, peer) {
                return r;
            }
            Setup::Start
        }
        "/api/v1/owner/passkeys/options" | "/api/v1/owner/passkeys/finish" if json_body(&req) => {
            if let Err(r) = admission(site, Purpose::OwnerCeremonyFinish, peer) {
                return r;
            }
            let verify = path.ends_with("/options");
            let Ok(body) = Limited::new(req.into_body(), MAX_BODY).collect().await else {
                return invalid();
            };
            let bytes = body.to_bytes();
            if verify {
                let Ok(input) = serde_json::from_slice::<SignedSetup>(&bytes) else {
                    return invalid();
                };
                let (Some(id), Some(proof)) = (
                    CeremonyId::parse(&input.ceremony),
                    OfflineOwnerProof::decode(&input.signature),
                ) else {
                    return invalid();
                };
                Setup::Verify(id, proof)
            } else {
                let Ok(input) = serde_json::from_slice::<NewPasskey>(&bytes) else {
                    return invalid();
                };
                let (
                    Some(id),
                    Some(credential_id),
                    Some(client_data_json),
                    Some(attestation_object),
                ) = (
                    CeremonyId::parse(&input.ceremony),
                    decode(&input.credential_id, 1364),
                    decode(&input.client_data_json, 5464),
                    decode(&input.attestation_object, 21846),
                )
                else {
                    return invalid();
                };
                Setup::Finish(
                    id,
                    crate::owner::Attestation {
                        credential_id,
                        client_data_json,
                        attestation_object,
                    },
                )
            }
        }
        _ => return invalid(),
    };

    let owner = site.owner.clone();
    site.database.run(move |store| {
        let Some(now)=now() else {return reject(500,"internal")};

        let (subject,revision)=match owner.credential_set(store){
            Ok(v)=>v,Err(e)=>return owner_status(e)
        };
        if revision != 0 {return reject(409,"conflict")}
        match action {
            Setup::Start=>{
                let request=match owner.begin_key_command(store,OwnerAction::RegisterPasskey,subject,revision,now,&mut OsEntropy){
                    Ok(v)=>v,Err(e)=>return owner_status(e)
                };
                answer(200,json!({"ceremony":request.ceremony.to_string(),"hostKey":hex(&crate::identity::host_fingerprint_digest(store.host_key())),
                    "subject":hex(subject.as_bytes()),"expectedRevision":revision,"nonce":hex(&request.nonce),"expiresAt":request.expires_at}))
            }
            Setup::Verify(id, proof) => {
                let command = match owner.finish_key_command(store, &id, &proof, now) {
                    Ok(v)=>v,Err(e)=>return owner_status(e)
                };
                let options=match owner.begin_registration(store,command,now,&mut OsEntropy){
                    Ok(v)=>v,Err(e)=>return owner_status(e)
                };
                answer(200,json!({"ceremony":options.ceremony.to_string(),"challenge":URL_SAFE_NO_PAD.encode(options.challenge),
                    "rpId":options.rp_id,"userId":URL_SAFE_NO_PAD.encode(options.user_id),"timeoutMs":options.timeout_ms,
                    "excludeCredentials":options.exclude_credentials.iter().map(|id|URL_SAFE_NO_PAD.encode(id)).collect::<Vec<_>>()}))
            }
            Setup::Finish(id,attestation)=>{
                match owner.finish_registration(store,None,&id,&attestation,now){
                    Ok(_)=>Response::builder().status(204).header(header::CACHE_CONTROL,"no-store").body(Full::new(Bytes::new())).unwrap(),
                    Err(e)=>owner_status(e)
                }
            }
        }
    }).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PasskeyCommandInput {
    ceremony: String,
    verifier: String,
    action: String,
    subject: String,
    expected_revision: u64,
    assertion: AssertionInput,
}

fn decode_hex32(text: &str) -> Option<crate::owner::ObjectDigest> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in text.as_bytes().chunks_exact(2).enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
        if chunk.iter().any(|b| b.is_ascii_uppercase()) {
            return None;
        }
    }
    Some(crate::owner::ObjectDigest(out))
}

fn creation_options_json(options: &crate::owner::CreationOptions) -> Value {
    json!({
        "ceremony": options.ceremony.to_string(),
        "challenge": URL_SAFE_NO_PAD.encode(options.challenge),
        "rpId": options.rp_id,
        "userId": URL_SAFE_NO_PAD.encode(options.user_id),
        "timeoutMs": options.timeout_ms,
        "excludeCredentials": options.exclude_credentials.iter().map(|id| URL_SAFE_NO_PAD.encode(id)).collect::<Vec<_>>()
    })
}

/// Authenticated team multi-passkey management: list, add (requires fresh passkey
/// command authorization), and remove (refuses removing the last active passkey).
pub(super) async fn passkeys(site: &Management, req: Request<Incoming>) -> Response<Full<Bytes>> {
    use super::enrollment::{error as reject, reply as answer};
    use crate::owner::OwnerAction;
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    if req.uri().query().is_some() || req.uri().authority().is_some() {
        return reject(404, "not-found");
    }
    let Some(origin) = has_single_header(&req, header::ORIGIN).map(str::to_owned) else {
        return reject(403, "wrong-origin");
    };
    if origin != site.owner.relying_party().origin() {
        return reject(403, "wrong-origin");
    }
    let cookie = cookie_token(&req);
    let authority = site.owner.clone();

    if method == Method::GET && path == "/api/v1/owner/passkeys" {
        if !no_body(&req) {
            return reject(400, "invalid-request");
        }
        return site
            .database
            .run(move |store| {
                let Some(now) = now() else {
                    return reject(500, "internal");
                };
                let auth =
                    match authority.authenticate(store, cookie.as_deref(), now, &mut OsEntropy) {
                        Ok(v) => v,
                        Err(e) => return owner_status(e),
                    };
                let (digest, revision) = match authority.credential_set(store) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                let list = match authority.credentials(store, &auth.session) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                let items: Vec<Value> = list
                    .into_iter()
                    .filter(|c| c.active)
                    .map(|c| {
                        json!({
                            "id": URL_SAFE_NO_PAD.encode(&c.credential_id),
                            "digest": hex(c.digest.as_bytes()),
                            "createdAt": c.created_at,
                            "lastUsedAt": c.last_used_at,
                        })
                    })
                    .collect();
                let mut res = answer(
                    200,
                    json!({"revision": revision, "digest": hex(digest.as_bytes()), "items": items}),
                );
                if let Some(rotated) = auth.rotated {
                    let rem = auth.session.expires_at().saturating_sub(now);
                    if let Ok(v) =
                        header::HeaderValue::from_str(&crate::owner::session_cookie(&rotated, rem))
                    {
                        res.headers_mut().append(header::SET_COOKIE, v);
                    }
                }
                res
            })
            .await;
    }

    if method != Method::POST || !json_body(&req) {
        return reject(400, "invalid-request");
    }
    let Some(csrf) = has_single_header(&req, header::HeaderName::from_static("x-bunny-hole-csrf"))
        .map(str::to_owned)
    else {
        return reject(403, "wrong-origin");
    };
    let Ok(body) = Limited::new(req.into_body(), MAX_BODY).collect().await else {
        return reject(400, "invalid-request");
    };
    let bytes = body.to_bytes();

    if path == "/api/v1/owner/passkeys/add/options" {
        let Ok(input) = serde_json::from_slice::<PasskeyCommandInput>(&bytes) else {
            return reject(400, "invalid-request");
        };
        let (Some(ceremony), Some(subject), Some(assertion)) = (
            CeremonyId::parse(&input.ceremony),
            decode_hex32(&input.subject),
            decode_assertion(input.assertion),
        ) else {
            return reject(400, "invalid-request");
        };
        if input.verifier != "passkey"
            || OwnerAction::parse(&input.action) != Some(OwnerAction::RegisterPasskey)
        {
            return reject(400, "invalid-request");
        }
        let expected_rev = input.expected_revision;
        return site
            .database
            .run(move |store| {
                let Some(now) = now() else {
                    return reject(500, "internal");
                };
                let auth = match authority.authenticate_write(
                    store,
                    cookie.as_deref(),
                    Some(&csrf),
                    Some(&origin),
                    now,
                    &mut OsEntropy,
                ) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                let command = match authority.finish_command(
                    store,
                    &auth.session,
                    &ceremony,
                    &assertion,
                    now,
                ) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                if command.action() != OwnerAction::RegisterPasskey
                    || *command.subject() != subject
                    || command.expected_revision() != expected_rev
                {
                    return reject(409, "conflict");
                }
                let options =
                    match authority.begin_registration(store, command, now, &mut OsEntropy) {
                        Ok(v) => v,
                        Err(e) => return owner_status(e),
                    };
                let mut res = answer(200, creation_options_json(&options));
                if let Some(rotated) = auth.rotated {
                    let rem = auth.session.expires_at().saturating_sub(now);
                    if let Ok(v) =
                        header::HeaderValue::from_str(&crate::owner::session_cookie(&rotated, rem))
                    {
                        res.headers_mut().append(header::SET_COOKIE, v);
                    }
                }
                res
            })
            .await;
    }

    if path == "/api/v1/owner/passkeys/add/finish" {
        let Ok(input) = serde_json::from_slice::<NewPasskey>(&bytes) else {
            return reject(400, "invalid-request");
        };
        let (Some(id), Some(credential_id), Some(client_data_json), Some(attestation_object)) = (
            CeremonyId::parse(&input.ceremony),
            decode(&input.credential_id, 1364),
            decode(&input.client_data_json, 5464),
            decode(&input.attestation_object, 21846),
        ) else {
            return reject(400, "invalid-request");
        };
        let attestation = crate::owner::Attestation {
            credential_id,
            client_data_json,
            attestation_object,
        };
        return site
            .database
            .run(move |store| {
                let Some(now) = now() else {
                    return reject(500, "internal");
                };
                let auth = match authority.authenticate_write(
                    store,
                    cookie.as_deref(),
                    Some(&csrf),
                    Some(&origin),
                    now,
                    &mut OsEntropy,
                ) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                match authority.finish_registration(
                    store,
                    Some(&auth.session),
                    &id,
                    &attestation,
                    now,
                ) {
                    Ok(_) => {
                        let mut res = Response::builder()
                            .status(204)
                            .header(header::CACHE_CONTROL, "no-store")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        if let Some(rotated) = auth.rotated {
                            let rem = auth.session.expires_at().saturating_sub(now);
                            if let Ok(v) = header::HeaderValue::from_str(
                                &crate::owner::session_cookie(&rotated, rem),
                            ) {
                                res.headers_mut().append(header::SET_COOKIE, v);
                            }
                        }
                        res
                    }
                    Err(e) => owner_status(e),
                }
            })
            .await;
    }

    if let Some(encoded_id) = path
        .strip_prefix("/api/v1/owner/passkeys/")
        .and_then(|s| s.strip_suffix("/remove"))
    {
        let Some(target_id) = decode(encoded_id, 1364) else {
            return reject(400, "invalid-request");
        };
        let Ok(input) = serde_json::from_slice::<PasskeyCommandInput>(&bytes) else {
            return reject(400, "invalid-request");
        };
        let (Some(ceremony), Some(subject), Some(assertion)) = (
            CeremonyId::parse(&input.ceremony),
            decode_hex32(&input.subject),
            decode_assertion(input.assertion),
        ) else {
            return reject(400, "invalid-request");
        };
        if input.verifier != "passkey"
            || OwnerAction::parse(&input.action) != Some(OwnerAction::RemovePasskey)
        {
            return reject(400, "invalid-request");
        }
        let expected_rev = input.expected_revision;
        return site
            .database
            .run(move |store| {
                let Some(now) = now() else {
                    return reject(500, "internal");
                };
                let auth = match authority.authenticate_write(
                    store,
                    cookie.as_deref(),
                    Some(&csrf),
                    Some(&origin),
                    now,
                    &mut OsEntropy,
                ) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                let command = match authority.finish_command(
                    store,
                    &auth.session,
                    &ceremony,
                    &assertion,
                    now,
                ) {
                    Ok(v) => v,
                    Err(e) => return owner_status(e),
                };
                if command.action() != OwnerAction::RemovePasskey
                    || *command.subject() != subject
                    || command.expected_revision() != expected_rev
                {
                    return reject(409, "conflict");
                }
                let active: i64 = match store.reader().query_row(
                    "SELECT COUNT(*) FROM owner_credentials WHERE status = 'active'",
                    [],
                    |r| r.get(0),
                ) {
                    Ok(n) => n,
                    Err(_) => return reject(500, "internal"),
                };
                if active <= 1 {
                    return reject(409, "last-passkey");
                }
                let target_matches = store
                    .reader()
                    .query_row(
                        "SELECT algorithm, public_key FROM owner_credentials WHERE id = ?1 AND status = 'active'",
                        [target_id.as_slice()],
                        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)),
                    )
                    .ok()
                    .is_some_and(|(alg, key)| {
                        crate::owner::credential_digest(&target_id, alg, &key) == subject
                    });
                if !target_matches {
                    return reject(409, "conflict");
                }
                match authority.remove_credential(store, command, now) {
                    Ok(()) => {
                        let mut res = Response::builder()
                            .status(204)
                            .header(header::CACHE_CONTROL, "no-store")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        if let Some(rotated) = auth.rotated {
                            let rem = auth.session.expires_at().saturating_sub(now);
                            if let Ok(v) = header::HeaderValue::from_str(&crate::owner::session_cookie(
                                &rotated, rem,
                            )) {
                                res.headers_mut().append(header::SET_COOKIE, v);
                            }
                        }
                        res
                    }
                    Err(e) => owner_status(e),
                }
            })
            .await;
    }

    reject(404, "not-found")
}
