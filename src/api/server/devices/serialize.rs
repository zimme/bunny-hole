use super::{Activity, Output, internal};
use crate::api::server::enrollment::{render, reply};
use crate::{
    identity::hex,
    owner::OwnerAuthority,
    policy::{GrantScope, Hostname},
    store::Store,
};
use serde_json::{Value, json};

pub(super) fn render_grant(grant: &crate::policy::GrantView) -> Value {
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

pub(super) fn render_route_request(request: &crate::policy::RouteRequestView) -> Value {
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

pub(super) fn render_suggestions(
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

/// Reservations are durable state. A ready row alone never proves live dispatch.
// Count only live permissions and actionable requests in the authenticated
// enrollment snapshot. Never include a destination or grant terms in this list.
pub(super) fn device_summaries(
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

pub(super) fn overview(
    store: &Store,
    authority: &OwnerAuthority,
    session: &crate::owner::ReadSession,
    activity: &Activity,
    registry: &crate::api::server::application::Registry,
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
        "SELECT rr.protocol, rr.hostname, rr.public_port, rr.persistent, rr.state,
                rr.request, rr.session_generation, rr.lease_expires_at, e.label
         FROM route_reservations rr
         JOIN route_requests req ON req.id = rr.request
         JOIN enrollments e ON e.id = req.enrollment
         ORDER BY rr.persistent DESC, rr.request LIMIT 101",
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
        let device:String=row.get(8)?;
        let serving = state == "ready" && (persistent || expiry.is_some_and(|until| now < until))
            && activity.serving(request, generation, now);
        let (state,serving) = match hostname.as_deref().filter(|_|serving).and_then(|name|registry.publication(name)) {
            Some(crate::client::commands::Publication::Pending)=>("provisioning",false),
            Some(crate::client::commands::Publication::Blocked)=>("failed",false),
            None=>(state.as_str(),serving),
        };
        Ok(json!({"protocol":protocol,"hostname":hostname,"port":port,"persistent":persistent,"state":state,"serving":serving,"device":device}))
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
