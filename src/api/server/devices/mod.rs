//! Every read and continuation authenticates again. A cursor selects only a bounded,
//! immutable snapshot held by this process and expires after one minute.

mod commands;
mod serialize;

use commands::{Command, CreateGrantInput, WriteInput, command, create_grant};
use serialize::{
    device_summaries, overview, render_grant, render_route_request, render_suggestions,
};

use super::{
    Management,
    enrollment::{decode, error, render, reply},
    owner,
};
use crate::{
    identity::{EnrollmentId, OsEntropy, hex},
    owner::{SessionToken, session_cookie},
    policy::PolicyError,
};
use bytes::Bytes;
use http::{Method, Request, Response, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub(super) type Output = Response<Full<Bytes>>;
const LIST: &str = "/api/v1/owner/enrollments";
pub(super) const START: &str = "/api/v1/owner/commands/challenges";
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
pub(super) fn invalid() -> Output {
    error(400, "invalid-request")
}
pub(super) fn internal() -> Output {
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

pub(super) fn policy_error(failure: PolicyError) -> Output {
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
    if let Some(token) = token
        && let Ok(value) = header::HeaderValue::from_str(&session_cookie(&token, remaining))
    {
        result.headers_mut().insert(header::SET_COOKIE, value);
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
            owner::has_single_header(&req, header::HeaderName::from_static("x-carrothole-csrf"))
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
                let Some(query) = query else {
                    return invalid();
                };
                match pages.lock() {
                    Ok(mut pages) => pages.page(query, &suggestions, || {
                        store
                            .dashboard_enrollments(&checked.session, now, ITEMS + 1)
                            .ok()
                            .and_then(|items| device_summaries(store, &items, now))
                    }),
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

#[cfg(test)]
mod tests {
    use super::commands::{Command, initial_grants};
    use super::serialize::render_suggestions;
    use super::*;
    use crate::policy::{GrantScope, PortRange};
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
