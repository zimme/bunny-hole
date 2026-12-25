use super::Management;
use crate::identity::{EnrollmentId, VerifiedStatusQuery};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct StatusProof {
    device_public_key: String,
    issued_at: u64,
    signature: String,
}
use crate::api::{Admission, Purpose};
use crate::identity::hex;
use crate::identity::{
    OsEntropy, PUBLIC_KEY_LEN, RequestError, SIGNATURE_LEN, Signature, VerifiedEnrollmentRequest,
};
use crate::store::{EnrollmentError, EnrollmentStatus};
use bytes::Bytes;
use http::{Request, Response, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    net::IpAddr,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Input {
    device_public_key: String,
    label: String,
    issued_at: u64,
    signature: String,
}

pub(super) use crate::identity::decode_hex as decode;

pub(super) fn reply(status: u16, body: Value) -> Response<Full<Bytes>> {
    let mut res = Response::new(Full::new(body.to_string().into()));
    *res.status_mut() =
        http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    res.headers_mut().insert(
        header::HeaderName::from_static("x-content-type-options"),
        header::HeaderValue::from_static("nosniff"),
    );
    res
}

pub(super) fn error(status: u16, code: &str) -> Response<Full<Bytes>> {
    let mut id = [0; 16];
    let request_id = if getrandom::fill(&mut id).is_ok() {
        hex(&id)
    } else {
        String::new()
    };
    reply(
        status,
        json!({"error":{"code":code,"requestId":request_id}}),
    )
}

pub(super) async fn handle(
    site: &Management,
    peer: IpAddr,
    req: Request<Incoming>,
    id: Option<EnrollmentId>,
) -> Response<Full<Bytes>> {
    let invalid = || error(400, "invalid-request");
    let busy = || error(503, "busy");
    let internal = || error(500, "internal");
    let now_ms = site.started.elapsed().as_millis() as u64;
    let Ok(admission) = site
        .limiter
        .lock()
        .map(|mut limiter| limiter.admit(Purpose::Enrollment, peer, now_ms))
    else {
        return internal();
    };
    if admission != Admission::Allowed {
        return error(429, "rate-limited");
    }
    let mut types = req.headers().get_all(header::CONTENT_TYPE).iter();
    if types.next().map(|h| h.as_bytes()) != Some(b"application/json")
        || types.next().is_some()
        || req.headers().contains_key(header::CONTENT_ENCODING)
        || req.headers().contains_key(header::TRANSFER_ENCODING)
        || !req.headers().contains_key(header::CONTENT_LENGTH)
    {
        return invalid();
    }
    let Ok(body) = Limited::new(req.into_body(), 16384).collect().await else {
        return invalid();
    };
    let bytes = body.to_bytes();
    let input = if id.is_some() {
        let Ok(proof) = serde_json::from_slice::<StatusProof>(&bytes) else {
            return invalid();
        };
        Input {
            device_public_key: proof.device_public_key,
            issued_at: proof.issued_at,
            signature: proof.signature,
            label: String::new(),
        }
    } else {
        let Ok(input) = serde_json::from_slice::<Input>(&bytes) else {
            return invalid();
        };
        input
    };
    let (Some(key), Some(signature)) = (
        decode::<PUBLIC_KEY_LEN>(&input.device_public_key),
        decode::<SIGNATURE_LEN>(&input.signature).map(Signature::from_bytes),
    ) else {
        return invalid();
    };

    let host = site.identity.public_key();
    site.database
        .run(move |store| {
            let Ok(elapsed) = SystemTime::now().duration_since(UNIX_EPOCH) else {
                return internal();
            };
            let now = elapsed.as_secs();
            let (view, created) = if let Some(id) = id {
                let query = match VerifiedStatusQuery::verify(
                    &host,
                    &key,
                    id,
                    input.issued_at,
                    &signature,
                    now,
                ) {
                    Ok(query) => query,
                    Err(RequestError::Stale) => return error(400, "stale"),
                    Err(RequestError::BadSignature) => return error(400, "bad-signature"),
                    Err(_) => return invalid(),
                };
                match store.device_enrollment_status(&query, now) {
                    Ok(view) => (view, false),
                    Err(EnrollmentError::NotFound) => return error(404, "not-found"),
                    Err(_) => return internal(),
                }
            } else {
                let request = match VerifiedEnrollmentRequest::verify(
                    &host,
                    &key,
                    &input.label,
                    input.issued_at,
                    &signature,
                    now,
                ) {
                    Ok(request) => request,
                    Err(RequestError::BadSignature) => return error(400, "bad-signature"),
                    Err(RequestError::Stale) => return error(400, "stale"),
                    Err(_) => return invalid(),
                };
                match store.admit_enrollment(&request, now, &mut OsEntropy) {
                    Ok(result) => result,
                    Err(EnrollmentError::AlreadyActive) => return error(409, "already-active"),
                    Err(EnrollmentError::Conflict) => return error(409, "conflict"),
                    Err(EnrollmentError::Revoked) => return error(409, "revoked"),
                    Err(EnrollmentError::Saturated) => return busy(),
                    Err(_) => return internal(),
                }
            };
            reply(if created { 201 } else { 200 }, render(&view))
        })
        .await
}

pub(super) fn render(view: &crate::store::EnrollmentView) -> Value {
    let (status, expires_at) = match view.status {
        EnrollmentStatus::Pending { expires_at } => ("pending", Some(expires_at)),
        EnrollmentStatus::Active => ("active", None),
        EnrollmentStatus::Revoked => ("revoked", None),
        EnrollmentStatus::Expired => ("expired", None),
    };
    json!({"id":view.id.to_string(),"devicePublicKey":hex(view.device.as_bytes()),"label":view.label,
    "verificationPhrase":view.phrase.as_str(),"status":status,"createdAt":view.created_at,
    "expiresAt":expires_at,"revision":view.revision})
}
