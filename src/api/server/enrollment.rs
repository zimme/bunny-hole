use super::Management;
use crate::api::{Admission, Purpose};
use crate::identity::hex;
use crate::identity::{OsEntropy, RequestError, VerifiedEnrollmentRequest};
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

fn decode<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2
        || !text
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return None;
    }
    let mut bytes = [0; N];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

fn reply(status: u16, body: Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .body(Full::new(body.to_string().into()))
        .unwrap()
}

fn error(status: u16, code: &str) -> Response<Full<Bytes>> {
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

pub(super) async fn register(
    site: &Management,
    peer: IpAddr,
    req: Request<Incoming>,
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
    let Ok(body) = Limited::new(req.into_body(), 2048).collect().await else {
        return invalid();
    };
    let Ok(input) = serde_json::from_slice::<Input>(&body.to_bytes()) else {
        return invalid();
    };
    let (Some(key), Some(signature)) = (
        decode::<32>(&input.device_public_key),
        decode::<64>(&input.signature),
    ) else {
        return invalid();
    };
    let Ok(mut state) = site.state.clone().try_lock_owned() else {
        return busy();
    };
    tokio::task::spawn_blocking(move || {
        let Ok(elapsed) = SystemTime::now().duration_since(UNIX_EPOCH) else {
            return internal();
        };
        let now = elapsed.as_secs();
        let request = match VerifiedEnrollmentRequest::verify(
            &state.identity.public_key(),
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
        let (view, created) = match state.store.admit_enrollment(&request, now, &mut OsEntropy) {
            Ok(result) => result,
            Err(EnrollmentError::AlreadyActive) => return error(409, "already-active"),
            Err(EnrollmentError::Conflict) => return error(409, "conflict"),
            Err(EnrollmentError::Revoked) => return error(409, "revoked"),
            Err(EnrollmentError::Saturated) => return busy(),
            Err(_) => return internal(),
        };
        let EnrollmentStatus::Pending { expires_at } = view.status else {
            return internal();
        };
        reply(
            if created { 201 } else { 200 },
            json!({
                "id":format!("enr_{}",hex(view.id.as_bytes())),
                "devicePublicKey":input.device_public_key,"label":view.label,
                "verificationPhrase":view.phrase.as_str(),"status":"pending",
                "createdAt":view.created_at,"expiresAt":expires_at,"revision":0
            }),
        )
    })
    .await
    .unwrap_or_else(|_| internal())
}
