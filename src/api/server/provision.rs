//! Pull-only provisioning feed. No provider credential or caller-selected name.
use super::{
    Management,
    devices::Activity,
    enrollment::{error, reply},
};
use crate::{
    identity::{HostIdentity, OwnerKeyCommitment, PublicKey},
    policy::RequestId,
    provision::{Intent, Operation, authenticate_poll, signed_snapshot},
};
use bytes::Bytes;
use http::{Request, Response, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) struct Poller {
    worker: OwnerKeyCommitment,
    used: Mutex<HashMap<[u8; 32], u64>>,
}
impl Poller {
    pub(super) fn new(worker: OwnerKeyCommitment) -> Self {
        Self {
            worker,
            used: Default::default(),
        }
    }
    fn authenticate(&self, body: &[u8], host: &PublicKey, now: u64) -> Option<[u8; 32]> {
        let (nonce, expires) = authenticate_poll(body, self.worker, host, now)?;
        let mut used = self.used.lock().ok()?;
        used.retain(|_, until| *until >= now);
        if used.len() >= 1024 || used.contains_key(&nonce) {
            return None;
        }
        used.insert(nonce, expires);
        Some(nonce)
    }
}

pub(super) async fn poll(site: &Management, req: Request<Incoming>) -> Response<Full<Bytes>> {
    let (Some(poller), Some(zone)) = (&site.provision, site.reserved.trusted_http_zone()) else {
        return error(404, "not-found");
    };
    if req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        != Some("application/json")
        || req.headers().contains_key(header::TRANSFER_ENCODING)
        || req.headers().contains_key(header::CONTENT_ENCODING)
        || !req.headers().contains_key(header::CONTENT_LENGTH)
    {
        return error(400, "invalid");
    }
    let Ok(data) = Limited::new(req.into_body(), 16384).collect().await else {
        return error(400, "invalid");
    };
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return error(503, "unavailable");
    };
    let now = now.as_secs();
    let Some(nonce) = poller.authenticate(&data.to_bytes(), &site.identity.public_key(), now)
    else {
        return error(403, "unauthorized");
    };
    let identity = site.identity.clone();
    let activity = site.activity.clone();
    let zone = zone.as_str().to_owned();
    site.database
        .run(
            move |store| match active(store.reader(), &zone, &identity, &activity, now) {
                Some(intents) => reply(200, signed_snapshot(&identity, nonce, intents)),
                None => error(503, "unavailable"),
            },
        )
        .await
}

pub(super) fn publication_id(request: &[u8; 16], generation: u64) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"carrothole/ensure/v1")
        .chain_update(request)
        .chain_update(generation.to_be_bytes())
        .finalize()
        .into()
}

pub(super) fn active(
    conn: &rusqlite::Connection,
    zone: &str,
    identity: &HostIdentity,
    activity: &Activity,
    now: u64,
) -> Option<Vec<Intent>> {
    let mut statement = conn
        .prepare(
            "SELECT r.id,r.hostname,g.id,g.revision,r.policy_revision,b.session_generation
         FROM route_reservations b JOIN route_requests r ON b.request=r.id
         JOIN grants g ON r.grant_id=g.id AND r.enrollment=g.enrollment
         JOIN enrollments e ON e.id=r.enrollment
         WHERE b.state='ready' AND b.protocol='http' AND b.hostname=r.hostname
         AND b.persistent=0 AND b.lease_expires_at>?1 AND e.status='active'
         AND r.status='approved' AND r.protocol='http' AND r.expires_at>?1
         AND r.private_network=0 AND r.persistent=0 AND g.dynamic_http=1
         AND g.hostname=?2 AND g.status='active' AND g.expires_at>?1
         ORDER BY r.id LIMIT 129",
        )
        .ok()?;
    let mut rows = statement
        .query(rusqlite::params![i64::try_from(now).ok()?, zone])
        .ok()?;
    let mut items = Vec::new();
    while let Some(row) = rows.next().ok()? {
        let request: [u8; 16] = row.get(0).ok()?;
        let generation: u64 = u64::try_from(row.get::<_, i64>(5).ok()?).ok()?;
        if !activity.serving(RequestId::from_bytes(request), Some(generation), now) {
            continue;
        }
        let hostname: String = row.get(1).ok()?;
        let grant_id: [u8; 16] = row.get(2).ok()?;
        let route_id = Sha256::new()
            .chain_update(b"carrothole/publication/v1")
            .chain_update(identity.public_key().as_bytes())
            .chain_update(grant_id)
            .chain_update(hostname.as_bytes())
            .finalize()
            .into();
        let id = publication_id(&request, generation);
        items.push(Intent {
            id,
            route_id,
            grant_id,
            hostname,
            operation: Operation::Ensure,
            grant_revision: u64::try_from(row.get::<_, i64>(3).ok()?).ok()?,
            route_revision: u64::try_from(row.get::<_, i64>(4).ok()?).ok()?,
            session_generation: generation,
        });
    }
    (items.len() <= 128).then_some(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replay_is_refused_even_inside_clock_window() {
        let key =
            HostIdentity::from_seed(&zeroize::Zeroizing::new([19; crate::identity::SEED_LEN]))
                .unwrap();
        let host =
            HostIdentity::from_seed(&zeroize::Zeroizing::new([21; crate::identity::SEED_LEN]))
                .unwrap();
        let public = host.public_key();
        let poller = Poller::new(OwnerKeyCommitment::from_public_key(&key.public_key()));
        let bytes = crate::provision::snapshot_request(&key, &public, [1; 32], 100);
        assert!(poller.authenticate(&bytes, &public, 100).is_some());
        assert!(poller.authenticate(&bytes, &public, 101).is_none());
    }

    #[test]
    fn only_a_live_dynamic_route_in_the_current_zone_is_publishable() {
        use crate::{
            identity::{EnrollmentId, SystemClock, hex},
            owner::ObjectDigest,
            policy::{Authorization, Destination, GrantId, Hostname, PublicBinding},
            quic::cancel_pair,
            session::SessionOwner,
            store::Store,
            transport::{CloseReason, SessionId},
        };
        use rusqlite::params;
        use std::{sync::Arc, time::Duration};

        const ZONE: &str = "apps.example.test";
        const APP: &str = "api.apps.example.test";

        let host =
            HostIdentity::from_seed(&zeroize::Zeroizing::new([20; crate::identity::SEED_LEN]))
                .unwrap();
        let key =
            HostIdentity::from_seed(&zeroize::Zeroizing::new([21; crate::identity::SEED_LEN]))
                .unwrap();
        let device = key.public_key();
        let enrollment = EnrollmentId([11; 16]);
        let mut suffix = [0; 12];
        getrandom::fill(&mut suffix).unwrap();
        let dir = std::env::temp_dir().join(hex(&suffix));
        std::fs::create_dir(&dir).unwrap();
        let database = Store::open(
            &dir.join("policy.db"),
            &host.public_key(),
            Duration::from_secs(1),
        )
        .unwrap();
        database
            .reader()
            .execute(
                "INSERT INTO enrollments (id,public_key,label,status,created_at,revision)
             VALUES (?1,?2,'fixture','active',1,3)",
                params![
                    enrollment.as_bytes().as_slice(),
                    device.as_bytes().as_slice()
                ],
            )
            .unwrap();

        let database = Arc::new(Mutex::new(database));
        let owner = SessionOwner::new(
            Arc::clone(&database),
            Duration::from_secs(1),
            Box::new(SystemClock),
        );
        let session = Arc::new(
            owner
                .issue(enrollment, device, SessionId::new([12; 16]).unwrap())
                .unwrap()
                .handle,
        );
        assert!(session.activate().unwrap().is_none());
        let generation = session.generation().get();
        let sql_generation = i64::try_from(generation).unwrap();
        let activity = Activity::default();
        let (cancel, token) = cancel_pair();
        let (_deadline, expires) =
            tokio::sync::watch::channel(tokio::time::Instant::now() + Duration::from_secs(60));

        let bind = |number: u8, hostname: &str, dynamic: bool| {
            let grant = GrantId::from_bytes([number; 16]);
            let request = RequestId::from_bytes([10 + number; 16]);
            let digest = ObjectDigest::of("route-request", request.as_bytes());
            let conn = database.lock().unwrap();
            let conn = conn.reader();
            conn.execute(
                "INSERT INTO grants (id,enrollment,revision,status,protocol,hostname,consent,
                                     private_network,persistent,max_lifetime,quota,created_at,
                                     expires_at,dynamic_http)
                 VALUES (?1,?2,2,'active','http',?3,'automatic',0,0,900,2,1,1000,?4)",
                params![
                    grant.as_bytes().as_slice(),
                    enrollment.as_bytes().as_slice(),
                    ZONE,
                    dynamic
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO route_requests (id,digest,enrollment,grant_id,operation,intent,
                                             policy_revision,protocol,hostname,scheme,address,
                                             port,private_network,persistent,lifetime,status,
                                             created_at,expires_at)
                 VALUES (?1,?2,?3,?4,?1,?2,3,'http',?5,'http',x'7f000001',
                         8080,0,0,899,'approved',1,900)",
                params![
                    request.as_bytes().as_slice(),
                    digest.as_bytes().as_slice(),
                    enrollment.as_bytes().as_slice(),
                    grant.as_bytes().as_slice(),
                    hostname,
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO route_reservations
                    (request,protocol,hostname,persistent,state,session_generation,local_bound,
                     ingress_verified,lease_expires_at)
                 VALUES (?1,'http',?2,0,'ready',?3,1,1,200)",
                params![request.as_bytes().as_slice(), hostname, sql_generation],
            )
            .unwrap();
            let auth = Authorization {
                version: 1,
                request,
                digest,
                enrollment,
                grant,
                policy_revision: 3,
                public: PublicBinding::Http(Hostname::parse(hostname).unwrap()),
                destination: Destination::Http(([127, 0, 0, 1], 8080).into()),
                persistent: false,
                expires_at: 900,
            };
            activity.track(&auth, &session, &token, expires.clone())
        };

        let dynamic_route = bind(1, APP, true);
        let static_route = bind(2, ZONE, false);
        let snapshot = |zone, now| {
            active(
                database.lock().unwrap().reader(),
                zone,
                &host,
                &activity,
                now,
            )
            .unwrap()
        };
        let present = snapshot(ZONE, 199);
        assert_eq!(present.len(), 1);
        assert_eq!(&present[0].hostname, APP);
        assert_eq!(present[0].grant_id, [1; 16]);
        assert_eq!(present[0].grant_revision, 2);
        assert_eq!(present[0].route_revision, 3);
        assert_eq!(present[0].operation, Operation::Ensure);
        assert_eq!(present[0].session_generation, generation);
        assert!(snapshot("other.example.test", 199).is_empty());
        assert!(snapshot(ZONE, 200).is_empty());

        let set_generation = |generation| {
            database
                .lock()
                .unwrap()
                .reader()
                .execute(
                    "UPDATE route_reservations SET session_generation=?1 WHERE hostname=?2",
                    params![generation, APP],
                )
                .unwrap();
        };
        set_generation(sql_generation + 1);
        assert!(snapshot(ZONE, 199).is_empty());
        set_generation(sql_generation);
        assert_eq!(snapshot(ZONE, 199), present);
        cancel.cancel(CloseReason::RouteGone);
        assert!(snapshot(ZONE, 199).is_empty());

        drop((dynamic_route, static_route, session, owner, database));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
