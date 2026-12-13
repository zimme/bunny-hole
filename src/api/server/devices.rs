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
    policy::PolicyError,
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
    fn page(&mut self, query: Query, load: impl FnOnce() -> Option<Vec<Value>>) -> Output {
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
        let body = json!({"items":snapshot.items[snapshot.offset..end],"snapshot":snapshot.tag,"nextPageToken":more.then_some(&next)});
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Command {
    verifier: String,
    action: String,
    subject: String,
    expected_revision: u64,
    ceremony: Option<String>,
    assertion: Option<owner::AssertionInput>,
}

fn command(
    authority: &OwnerAuthority,
    store: &mut Store,
    session: &WriteSession,
    path: &str,
    input: Command,
    now: u64,
) -> Output {
    let Some(action @ (OwnerAction::ApproveEnrollment | OwnerAction::RevokeEnrollment)) =
        OwnerAction::parse(&input.action)
    else {
        return invalid();
    };
    let Some(subject) = decode::<32>(&input.subject).map(ObjectDigest) else {
        return invalid();
    };
    if input.verifier != "passkey" {
        return invalid();
    }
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
    let Some((id, verb)) = path
        .strip_prefix("/api/v1/owner/enrollments/")
        .and_then(|s| s.split_once('/'))
    else {
        return invalid();
    };
    let Some(id) = EnrollmentId::parse(id) else {
        return invalid();
    };
    if !matches!(
        (action, verb),
        (OwnerAction::ApproveEnrollment, "approve") | (OwnerAction::RevokeEnrollment, "revoke")
    ) {
        return invalid();
    }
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
    let result = if action == OwnerAction::ApproveEnrollment {
        store.approve_device(proof, &id, now)
    } else {
        store.revoke_device(proof, &id, now)
    };
    match result {
        Ok(revision) => reply(200, json!({"revision":revision})),
        Err(PolicyError::NotFound) => error(404, "not-found"),
        Err(PolicyError::Expired) => error(410, "expired"),
        Err(PolicyError::SignerRevoked | PolicyError::WrongSubject | PolicyError::WrongAction) => {
            error(403, "unauthorized")
        }
        Err(PolicyError::StaleRevision | PolicyError::AlreadyActive | PolicyError::Revoked) => {
            error(409, "conflict")
        }
        Err(_) => internal(),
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
    let Some(query) = Query::parse(req.uri().query()) else {
        return invalid();
    };
    if path != LIST && req.uri().query().is_some() {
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
        let Ok(input) = serde_json::from_slice::<Command>(&body.to_bytes()) else {
            return invalid();
        };
        Some((origin, csrf, input))
    } else if req.method() == Method::GET && owner::no_body(&req) {
        None
    } else {
        return invalid();
    };
    let Ok(mut state) = site.state.clone().try_lock_owned() else {
        return error(503, "busy");
    };
    let authority = site.owner.clone();
    let pages: Arc<Mutex<Pages>> = site.pages.clone();
    tokio::task::spawn_blocking(move || {
        let Ok(clock) = SystemTime::now().duration_since(UNIX_EPOCH) else {
            return internal();
        };
        let now = clock.as_secs();
        let store = &mut state.store;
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
            let output = command(&authority, store, &checked.session, &path, input, now);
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
            overview(store, &authority, &checked.session)
        } else if path == LIST {
            match pages.lock() {
                Ok(mut pages) => pages.page(query, || {
                    store
                        .dashboard_enrollments(&checked.session, now, ITEMS + 1)
                        .ok()
                        .map(|items| items.iter().map(render).collect())
                }),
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
    .unwrap_or_else(|_| internal())
}

/// Reservations are durable state. A ready row alone never proves live dispatch.
fn overview(
    store: &Store,
    authority: &OwnerAuthority,
    session: &crate::owner::ReadSession,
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
        "SELECT protocol,hostname,public_port,persistent,state FROM route_reservations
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
        Ok(json!({"protocol":protocol,"hostname":hostname,"port":port,"persistent":persistent,"state":state}))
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
        let reply = pages.page(query, || {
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
        assert_eq!(pages.page(query("pending"), || panic!()).status(), 400);
        let reply = pages.page(query("active"), || panic!());
        let next: Value =
            serde_json::from_slice(&reply.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(first["snapshot"], next["snapshot"]);
        assert_eq!(next["items"][0]["id"], 2);
        assert!(next["nextPageToken"].is_null());
        assert_eq!(pages.page(query("active"), || panic!()).status(), 400);
    }
}
