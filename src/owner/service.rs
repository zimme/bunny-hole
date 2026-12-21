//! Store-backed owner ceremonies, sessions and commands.
//!
//! Every `finish_*` consumes its challenge first, inside one `IMMEDIATE`
//! transaction, and commits that consumption even when verification fails: a
//! ceremony is attempted at most once. Effects are written in the same transaction
//! only after verification succeeds; a storage failure rolls everything back.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

use super::proof::{
    CeremonyId, ObjectDigest, OwnerAction, ProofRequest, ProofScope, Purpose, owner_proof_message,
    webauthn_challenge,
};
use super::session::{
    CsrfToken, ReadSession, SESSION_ABSOLUTE, SESSION_IDLE, SESSION_ROTATE, SessionToken,
    WriteSession, check_origin, session_cookie,
};
use super::webauthn::{
    Assertion, Attestation, COSE_EDDSA, COSE_ES256, CreationOptions, CredentialKey,
    MAX_CREDENTIAL_ID, RelyingParty, RequestOptions, verify_assertion, verify_registration,
};
use super::{CommandSigner, OwnerError, VerifiedOwnerCommand};
use crate::identity::{Entropy, OfflineOwnerProof, OwnerKeyCommitment, PublicKey, push_bytes};
use crate::store::{Store, StoreError, Tx};

/// Seconds a ceremony challenge stays valid.
pub const CHALLENGE_LIFETIME: u64 = 300;
/// Pending challenges not bound to a session, per purpose. Each purpose (sign-in,
/// recovery, owner key command, registration) is its own pool. A full pool refuses
/// new challenges with [`OwnerError::Busy`] after expired ones are reaped; nothing is
/// evicted, so a flood can neither displace a challenge the owner already holds nor
/// exhaust another purpose's pool. Per-client rate limits belong to the HTTP layer.
pub const MAX_UNBOUND_CHALLENGES: i64 = 32;
/// Audit records older than this are removed on the next audit write.
pub const AUDIT_RETENTION: u64 = 90 * 24 * 60 * 60;
/// Failure events (`failed:*`) kept by count; the oldest beyond this are removed.
/// Success and state-change events are never removed by count, only by age, so
/// failures cannot push them out.
pub const MAX_AUDIT_FAILURES: i64 = 10_000;

const USER_HANDLE_TAG: &[u8] = b"carrothole/owner-user/v1";
/// Removes the oldest failure events beyond [`MAX_AUDIT_FAILURES`]. Only `failed:*`
/// rows match; success and state-change events are never pruned by count.
const PRUNE_FAILURES: &str = "DELETE FROM owner_audit WHERE event LIKE 'failed:%' AND seq <= (
       SELECT seq FROM owner_audit WHERE event LIKE 'failed:%'
       ORDER BY seq DESC LIMIT 1 OFFSET ?1)";
/// Single statement that consumes a challenge. Kept as one constant so the
/// mutation witness in `scripts/check-rust.sh` targets exactly this control.
const CONSUME_CHALLENGE: &str = "DELETE FROM owner_challenges WHERE id = ?1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Bootstrap {
    /// First start: the configured owner key was bound.
    Created,
    Unchanged,
    /// The configured key differs from the bound one. Every passkey, session and
    /// pending challenge was revoked; recover with the new key.
    Rotated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Verifier {
    Passkey,
    OwnerKey,
}

impl Verifier {
    fn as_str(self) -> &'static str {
        match self {
            Self::Passkey => "passkey",
            Self::OwnerKey => "owner-key",
        }
    }
}

struct Challenge {
    verifier: Verifier,
    session: Option<[u8; 16]>,
    scope: ProofScope,
    nonce: [u8; 32],
    expires_at: u64,
}

impl Challenge {
    fn message(&self, host: &PublicKey) -> Vec<u8> {
        owner_proof_message(host, &self.scope, &self.nonce, self.expires_at)
    }
}

/// A new owner session. Send `cookie()` as `Set-Cookie` and embed `csrf` in the
/// management page; neither is stored by the host.
#[derive(Debug)]
pub struct NewSession {
    pub token: SessionToken,
    pub csrf: CsrfToken,
    pub expires_at: u64,
}

impl NewSession {
    pub fn cookie(&self, now: u64) -> String {
        session_cookie(&self.token, self.expires_at.saturating_sub(now))
    }
}

/// An authenticated session and, when it was rotated, the replacement token that
/// must be sent as a new cookie. The presented token no longer works.
#[derive(Debug)]
pub struct SessionCheck<S> {
    pub session: S,
    pub rotated: Option<SessionToken>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CredentialView {
    /// Subject for a `RemovePasskey` command.
    pub digest: ObjectDigest,
    pub credential_id: Vec<u8>,
    pub algorithm: i64,
    pub active: bool,
    pub sign_count: u32,
    pub created_at: u64,
    pub last_used_at: Option<u64>,
}

/// One owner audit event. Holds no signature, cookie, CSRF token, challenge or raw
/// credential ID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditRecord {
    pub at: u64,
    pub event: String,
    /// Digest of the credential involved.
    pub credential: Option<ObjectDigest>,
    pub action: Option<String>,
    pub subject: Option<ObjectDigest>,
    pub revision: Option<u64>,
}

/// Owner access for one host: the bound owner key commitment and the exact relying party.
pub struct OwnerAuthority {
    host: PublicKey,
    owner_key: OwnerKeyCommitment,
    rp: RelyingParty,
    user_id: [u8; 16],
    /// Finishes presenting an unknown, expired or consumed ceremony. Counted in
    /// memory instead of audited: they need no authentication and would otherwise
    /// let anyone grow or churn the audit log.
    unknown_ceremonies: AtomicU64,
}

impl fmt::Debug for OwnerAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnerAuthority")
            .field("host", &self.host)
            .field("owner_key", &self.owner_key)
            .field("rp", &self.rp)
            .finish()
    }
}

impl OwnerAuthority {
    /// Bind the deployment owner key commitment to the store. A changed key revokes
    /// every passkey, session and pending challenge in one transaction.
    pub fn bootstrap(
        store: &mut Store,
        owner_key: OwnerKeyCommitment,
        rp: RelyingParty,
        now: u64,
    ) -> Result<(Self, Bootstrap), OwnerError> {
        let host = store.host_key().clone();
        if owner_key.matches(&host) {
            return Err(OwnerError::OwnerKeyIsHostKey);
        }
        let now_sql = sql_time(now)?;
        let outcome = store.transaction(|tx| -> Result<Bootstrap, OwnerError> {
            let conn = tx.connection();
            let bound: Option<Vec<u8>> = conn
                .query_row("SELECT public_key FROM owner_state", [], |r| r.get(0))
                .optional()?;
            match bound {
                None => {
                    conn.execute(
                        "INSERT INTO owner_state (singleton, public_key, revision) VALUES (1, ?1, 0)",
                        [owner_key.as_bytes().as_slice()],
                    )?;
                    audit(conn, now, "owner-key-bound", None, None, None, Some(0))?;
                    Ok(Bootstrap::Created)
                }
                Some(key) if key == owner_key.as_bytes() => Ok(Bootstrap::Unchanged),
                Some(_) => {
                    revoke_all(conn, now_sql)?;
                    conn.execute("DELETE FROM owner_challenges", [])?;
                    conn.execute(
                        "UPDATE owner_state SET public_key = ?1, revision = revision + 1",
                        [owner_key.as_bytes().as_slice()],
                    )?;
                    let revision = current_revision(conn)?;
                    audit(conn, now, "owner-key-rotated", None, None, None, Some(revision))?;
                    Ok(Bootstrap::Rotated)
                }
            }
        })?;
        let mut h = Sha256::new();
        h.update(USER_HANDLE_TAG);
        h.update(host.as_bytes());
        let digest = h.finalize();
        let mut user_id = [0; 16];
        user_id.copy_from_slice(&digest[..16]);
        Ok((
            Self {
                host,
                owner_key,
                rp,
                user_id,
                unknown_ceremonies: AtomicU64::new(0),
            },
            outcome,
        ))
    }

    pub fn relying_party(&self) -> &RelyingParty {
        &self.rp
    }

    /// Ceremony finishes rejected as unknown, expired or already consumed since this
    /// authority was created. Not persisted; export it as a metric.
    pub fn unknown_ceremonies(&self) -> u64 {
        self.unknown_ceremonies.load(Ordering::Relaxed)
    }

    /// The WebAuthn user handle of the single owner.
    pub fn user_id(&self) -> [u8; 16] {
        self.user_id
    }

    /// Current credential-set digest and revision: the subject and expected revision
    /// of `RegisterPasskey` commands and recovery.
    pub fn credential_set(&self, store: &Store) -> Result<(ObjectDigest, u64), OwnerError> {
        credential_set(store.reader())
    }

    pub fn credentials(
        &self,
        store: &Store,
        _session: &ReadSession,
    ) -> Result<Vec<CredentialView>, OwnerError> {
        let conn = store.reader();
        let mut statement = conn.prepare(
            "SELECT id, algorithm, public_key, sign_count, status, created_at, last_used_at
             FROM owner_credentials ORDER BY created_at, id",
        )?;
        let rows = statement.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, Option<i64>>(6)?,
            ))
        })?;
        let mut views = Vec::new();
        for row in rows {
            let (id, algorithm, key, count, status, created, used) = row?;
            views.push(CredentialView {
                digest: credential_digest(&id, algorithm, &key),
                credential_id: id,
                algorithm,
                active: status == "active",
                sign_count: u32::try_from(count).map_err(|_| corrupt())?,
                created_at: from_sql(created)?,
                last_used_at: used.map(from_sql).transpose()?,
            });
        }
        Ok(views)
    }

    /// Newest audit records first, at most `limit`.
    pub fn audit_log(
        &self,
        store: &Store,
        _session: &ReadSession,
        limit: u32,
    ) -> Result<Vec<AuditRecord>, OwnerError> {
        let conn = store.reader();
        let mut statement = conn.prepare(
            "SELECT at, event, credential, action, subject, revision FROM owner_audit
             ORDER BY seq DESC LIMIT ?1",
        )?;
        let rows = statement.query_map([limit], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<Vec<u8>>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<Vec<u8>>>(4)?,
                r.get::<_, Option<i64>>(5)?,
            ))
        })?;
        let mut records = Vec::new();
        for row in rows {
            let (at, event, credential, action, subject, revision) = row?;
            records.push(AuditRecord {
                at: from_sql(at)?,
                event,
                credential: credential.map(digest32).transpose()?,
                action,
                subject: subject.map(digest32).transpose()?,
                revision: revision.map(from_sql).transpose()?,
            });
        }
        Ok(records)
    }

    // ---- Sign-in and sessions ----

    pub fn begin_sign_in(
        &self,
        store: &mut Store,
        now: u64,
        entropy: &mut dyn Entropy,
    ) -> Result<RequestOptions, OwnerError> {
        let scope = ProofScope {
            purpose: Purpose::SignIn,
            action: None,
            subject: None,
            revision: 0,
        };
        store.transaction(|tx| {
            let conn = tx.connection();
            self.request_options(conn, entropy, now, scope, None)
        })
    }

    /// Verify a sign-in assertion and create a session for its credential.
    pub fn finish_sign_in(
        &self,
        store: &mut Store,
        ceremony: &CeremonyId,
        assertion: &Assertion,
        now: u64,
        entropy: &mut dyn Entropy,
    ) -> Result<NewSession, OwnerError> {
        self.finish(store, ceremony, now, |conn, challenge| {
            expect(challenge, Purpose::SignIn, Verifier::Passkey)?;
            let (count, _) = self.verify_passkey(conn, challenge, assertion)?;
            Ok(move |conn: &Connection| {
                record_use(conn, &assertion.credential_id, count, now)?;
                let session = create_session(conn, entropy, &assertion.credential_id, now)?;
                audit(
                    conn,
                    now,
                    "signed-in",
                    Some(&assertion.credential_id),
                    None,
                    None,
                    None,
                )?;
                Ok(session)
            })
        })
    }

    /// Authenticate a read request by its session cookie value.
    pub fn authenticate(
        &self,
        store: &mut Store,
        cookie: Option<&str>,
        now: u64,
        entropy: &mut dyn Entropy,
    ) -> Result<SessionCheck<ReadSession>, OwnerError> {
        let (_, expires_at, rotated) = self.lookup(store, cookie, None, now, entropy)?;
        Ok(SessionCheck {
            session: ReadSession::after_authentication(expires_at),
            rotated,
        })
    }

    /// Authenticate a write request: exact `Origin`, session cookie and the
    /// session's CSRF token. A write also needs a fresh command proof.
    pub fn authenticate_write(
        &self,
        store: &mut Store,
        cookie: Option<&str>,
        csrf: Option<&str>,
        origin: Option<&str>,
        now: u64,
        entropy: &mut dyn Entropy,
    ) -> Result<SessionCheck<WriteSession>, OwnerError> {
        check_origin(origin, &self.rp)?;
        let (id, expires_at, rotated) = self.lookup(store, cookie, Some(csrf), now, entropy)?;
        Ok(SessionCheck {
            session: WriteSession::after_authentication(id, expires_at),
            rotated,
        })
    }

    pub fn sign_out(
        &self,
        store: &mut Store,
        session: WriteSession,
        now: u64,
    ) -> Result<(), OwnerError> {
        store.transaction(|tx| {
            let conn = tx.connection();
            conn.execute(
                "DELETE FROM owner_sessions WHERE id = ?1",
                [session.id().as_slice()],
            )?;
            audit(conn, now, "signed-out", None, None, None, None)
        })
    }

    // ---- Owner commands ----

    /// Issue the passkey challenge for one exact command in this session. Only the
    /// latest command challenge of a session stays valid.
    #[allow(clippy::too_many_arguments)]
    pub fn begin_command(
        &self,
        store: &mut Store,
        session: &WriteSession,
        action: OwnerAction,
        subject: ObjectDigest,
        expected_revision: u64,
        now: u64,
        entropy: &mut dyn Entropy,
    ) -> Result<RequestOptions, OwnerError> {
        let scope = command_scope(action, subject, expected_revision)?;
        store.transaction(|tx| {
            let conn = tx.connection();
            self.request_options(conn, entropy, now, scope, Some(session.id()))
        })
    }

    /// Verify the passkey assertion for this session's command ceremony.
    pub fn finish_command(
        &self,
        store: &mut Store,
        session: &WriteSession,
        ceremony: &CeremonyId,
        assertion: &Assertion,
        now: u64,
    ) -> Result<VerifiedOwnerCommand, OwnerError> {
        self.finish(store, ceremony, now, |conn, challenge| {
            if challenge.session != Some(*session.id()) {
                return Err(OwnerError::UnknownCeremony);
            }
            expect(challenge, Purpose::Command, Verifier::Passkey)?;
            let (count, digest) = self.verify_passkey(conn, challenge, assertion)?;
            let scope = challenge.scope;
            let session = challenge.session;
            Ok(move |conn: &Connection| {
                record_use(conn, &assertion.credential_id, count, now)?;
                command_verified(
                    conn,
                    now,
                    Some(&assertion.credential_id),
                    &scope,
                    CommandSigner::Passkey(digest),
                    session,
                )
            })
        })
    }

    /// Issue an offline owner key challenge for one exact command.
    pub fn begin_key_command(
        &self,
        store: &mut Store,
        action: OwnerAction,
        subject: ObjectDigest,
        expected_revision: u64,
        now: u64,
        entropy: &mut dyn Entropy,
    ) -> Result<ProofRequest, OwnerError> {
        let scope = command_scope(action, subject, expected_revision)?;
        store.transaction(|tx| {
            let conn = tx.connection();
            self.proof_request(conn, entropy, now, scope)
        })
    }

    pub fn finish_key_command(
        &self,
        store: &mut Store,
        ceremony: &CeremonyId,
        proof: &OfflineOwnerProof,
        now: u64,
    ) -> Result<VerifiedOwnerCommand, OwnerError> {
        self.finish(store, ceremony, now, |_, challenge| {
            expect(challenge, Purpose::Command, Verifier::OwnerKey)?;
            self.verify_owner_key(challenge, proof)?;
            let scope = challenge.scope;
            Ok(move |conn: &Connection| {
                command_verified(conn, now, None, &scope, CommandSigner::OwnerKey, None)
            })
        })
    }

    // ---- Passkey registration, removal and recovery ----

    /// Start registering another passkey, authorized by a verified
    /// `RegisterPasskey` command over the current credential set. A command proven
    /// with a passkey binds the registration ceremony to that command's session;
    /// `finish_registration` then requires the same session.
    pub fn begin_registration(
        &self,
        store: &mut Store,
        command: VerifiedOwnerCommand,
        now: u64,
        entropy: &mut dyn Entropy,
    ) -> Result<CreationOptions, OwnerError> {
        if command.action() != OwnerAction::RegisterPasskey {
            return Err(OwnerError::WrongPurpose);
        }
        store.transaction(|tx| {
            let conn = tx.connection();
            let (digest, revision) = credential_set(conn)?;
            if digest != *command.subject() || revision != command.expected_revision() {
                return Err(OwnerError::StaleRevision);
            }
            let session = command.session();
            if let Some(id) = &session {
                let live: bool = conn.query_row(
                    "SELECT EXISTS (SELECT 1 FROM owner_sessions WHERE id = ?1)",
                    [id.as_slice()],
                    |r| r.get(0),
                )?;
                if !live {
                    return Err(OwnerError::NoSession);
                }
            }
            self.creation_options(conn, entropy, now, digest, revision, session.as_ref())
        })
    }

    /// Finish a registration ceremony. `session` must be the session the ceremony
    /// was bound to (`None` for recovery or an owner key command).
    pub fn finish_registration(
        &self,
        store: &mut Store,
        session: Option<&WriteSession>,
        ceremony: &CeremonyId,
        attestation: &Attestation,
        now: u64,
    ) -> Result<CredentialView, OwnerError> {
        let now_sql = sql_time(now)?;
        self.finish(store, ceremony, now, |conn, challenge| {
            if challenge.session != session.map(|s| *s.id()) {
                return Err(OwnerError::UnknownCeremony);
            }
            expect(challenge, Purpose::Register, Verifier::Passkey)?;
            let challenge_bytes = webauthn_challenge(&challenge.message(&self.host));
            let credential = verify_registration(attestation, &challenge_bytes, &self.rp)?;
            let (digest, revision) = credential_set(conn)?;
            if Some(digest) != challenge.scope.subject || revision != challenge.scope.revision {
                return Err(OwnerError::StaleRevision);
            }
            let exists: bool = conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM owner_credentials WHERE id = ?1)",
                [&credential.id],
                |r| r.get(0),
            )?;
            if exists {
                return Err(OwnerError::DuplicateCredential);
            }
            Ok(move |conn: &Connection| {
                conn.execute(
                    "INSERT INTO owner_credentials
                     (id, algorithm, public_key, sign_count, status, created_at)
                     VALUES (?1, ?2, ?3, ?4, 'active', ?5)",
                    params![
                        credential.id,
                        credential.key.algorithm,
                        credential.key.key,
                        credential.sign_count,
                        now_sql
                    ],
                )?;
                advance_revision(conn)?;
                let revision = current_revision(conn)?;
                audit(
                    conn,
                    now,
                    "credential-registered",
                    Some(&credential.id),
                    Some(OwnerAction::RegisterPasskey),
                    None,
                    Some(revision),
                )?;
                Ok(CredentialView {
                    digest: credential_digest(
                        &credential.id,
                        credential.key.algorithm,
                        &credential.key.key,
                    ),
                    credential_id: credential.id,
                    algorithm: credential.key.algorithm,
                    active: true,
                    sign_count: credential.sign_count,
                    created_at: now,
                    last_used_at: None,
                })
            })
        })
    }

    /// Revoke the passkey named by a verified `RemovePasskey` command. Its sessions
    /// end in the same transaction.
    pub fn remove_credential(
        &self,
        store: &mut Store,
        command: VerifiedOwnerCommand,
        now: u64,
    ) -> Result<(), OwnerError> {
        if command.action() != OwnerAction::RemovePasskey {
            return Err(OwnerError::WrongPurpose);
        }
        let now_sql = sql_time(now)?;
        store.transaction(|tx| {
            let conn = tx.connection();
            if current_revision(conn)? != command.expected_revision() {
                return Err(OwnerError::StaleRevision);
            }
            let mut statement = conn.prepare(
                "SELECT id, algorithm, public_key FROM owner_credentials WHERE status = 'active'",
            )?;
            let mut target = None;
            for row in statement.query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            })? {
                let (id, algorithm, key) = row?;
                if credential_digest(&id, algorithm, &key) == *command.subject() {
                    target = Some(id);
                }
            }
            let id = target.ok_or(OwnerError::UnknownCredential)?;
            conn.execute(
                "UPDATE owner_credentials SET status = 'revoked', revoked_at = ?2 WHERE id = ?1",
                params![id, now_sql],
            )?;
            advance_revision(conn)?;
            let revision = current_revision(conn)?;
            audit(
                conn,
                now,
                "credential-removed",
                Some(&id),
                Some(OwnerAction::RemovePasskey),
                Some(command.subject()),
                Some(revision),
            )
        })
    }

    /// Offline owner key challenge to recover access after losing passkeys. It is
    /// bound to the current credential set and revision.
    pub fn begin_recovery(
        &self,
        store: &mut Store,
        now: u64,
        entropy: &mut dyn Entropy,
    ) -> Result<ProofRequest, OwnerError> {
        store.transaction(|tx| {
            let conn = tx.connection();
            let (digest, revision) = credential_set(conn)?;
            let scope = ProofScope {
                purpose: Purpose::Recovery,
                action: Some(OwnerAction::RecoverAccess),
                subject: Some(digest),
                revision,
            };
            self.proof_request(conn, entropy, now, scope)
        })
    }

    /// Verify the owner key recovery proof, revoke every passkey and session, and
    /// open one registration ceremony.
    pub fn finish_recovery(
        &self,
        store: &mut Store,
        ceremony: &CeremonyId,
        proof: &OfflineOwnerProof,
        now: u64,
        entropy: &mut dyn Entropy,
    ) -> Result<CreationOptions, OwnerError> {
        let now_sql = sql_time(now)?;
        self.finish(store, ceremony, now, |conn, challenge| {
            expect(challenge, Purpose::Recovery, Verifier::OwnerKey)?;
            self.verify_owner_key(challenge, proof)?;
            let (digest, revision) = credential_set(conn)?;
            if Some(digest) != challenge.scope.subject || revision != challenge.scope.revision {
                return Err(OwnerError::StaleRevision);
            }
            Ok(move |conn: &Connection| {
                revoke_all(conn, now_sql)?;
                advance_revision(conn)?;
                let (digest, revision) = credential_set(conn)?;
                audit(
                    conn,
                    now,
                    "access-recovered",
                    None,
                    Some(OwnerAction::RecoverAccess),
                    None,
                    Some(revision),
                )?;
                self.creation_options(conn, entropy, now, digest, revision, None)
            })
        })
    }

    // ---- Internals ----

    /// Consume the challenge, run `verify` (reads only), and apply its effect. A
    /// verification failure commits the consumption and an audit event; a storage
    /// failure rolls back everything. An unknown or expired ceremony is only counted
    /// in memory: it writes no audit row.
    fn finish<T, F, V>(
        &self,
        store: &mut Store,
        ceremony: &CeremonyId,
        now: u64,
        verify: V,
    ) -> Result<T, OwnerError>
    where
        F: FnOnce(&Connection) -> Result<T, OwnerError>,
        V: FnOnce(&Connection, &Challenge) -> Result<F, OwnerError>,
    {
        store.transaction(|tx| -> Result<Result<T, OwnerError>, OwnerError> {
            let conn = tx.connection();
            let Some(challenge) = consume(conn, ceremony, now)? else {
                self.unknown_ceremonies.fetch_add(1, Ordering::Relaxed);
                return Ok(Err(OwnerError::UnknownCeremony));
            };
            match verify(conn, &challenge) {
                Ok(effect) => effect(conn).map(Ok),
                Err(OwnerError::Store(e)) => Err(OwnerError::Store(e)),
                Err(e) => {
                    let event = format!("failed:{}", e.code());
                    audit(
                        conn,
                        now,
                        &event,
                        None,
                        challenge.scope.action,
                        challenge.scope.subject.as_ref(),
                        None,
                    )?;
                    Ok(Err(e))
                }
            }
        })?
    }

    fn verify_owner_key(
        &self,
        challenge: &Challenge,
        proof: &OfflineOwnerProof,
    ) -> Result<(), OwnerError> {
        if !self.owner_key.matches(&proof.public_key) {
            return Err(OwnerError::BadProof);
        }
        if proof.public_key == self.host {
            return Err(OwnerError::OwnerKeyIsHostKey);
        }
        if !proof
            .public_key
            .verify(&challenge.message(&self.host), &proof.signature)
        {
            return Err(OwnerError::BadProof);
        }
        Ok(())
    }

    /// Verify an assertion over this challenge; returns the new counter and the
    /// credential digest.
    fn verify_passkey(
        &self,
        conn: &Connection,
        challenge: &Challenge,
        assertion: &Assertion,
    ) -> Result<(u32, ObjectDigest), OwnerError> {
        if assertion.credential_id.is_empty() || assertion.credential_id.len() > MAX_CREDENTIAL_ID {
            return Err(OwnerError::Malformed);
        }
        if let Some(handle) = &assertion.user_handle
            && handle[..] != self.user_id[..]
        {
            return Err(OwnerError::WrongUser);
        }
        let row = conn
            .query_row(
                "SELECT algorithm, public_key, sign_count, status FROM owner_credentials
                 WHERE id = ?1",
                [&assertion.credential_id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?;
        let (algorithm, key, stored, status) = row.ok_or(OwnerError::UnknownCredential)?;
        if status != "active" {
            return Err(OwnerError::RevokedCredential);
        }
        let digest = credential_digest(&assertion.credential_id, algorithm, &key);
        let key = CredentialKey::from_stored(algorithm, key)?;
        let challenge_bytes = webauthn_challenge(&challenge.message(&self.host));
        let count = verify_assertion(assertion, &challenge_bytes, &self.rp, &key)?;
        let stored = u32::try_from(stored).map_err(|_| corrupt())?;
        if !counter_advances(stored, count) {
            return Err(OwnerError::CounterRegression);
        }
        Ok((count, digest))
    }

    fn lookup(
        &self,
        store: &mut Store,
        cookie: Option<&str>,
        csrf: Option<Option<&str>>,
        now: u64,
        entropy: &mut dyn Entropy,
    ) -> Result<([u8; 16], u64, Option<SessionToken>), OwnerError> {
        let token = cookie
            .and_then(SessionToken::parse)
            .ok_or(OwnerError::NoSession)?;
        let now_sql = sql_time(now)?;
        store.transaction(|tx| -> Result<Result<_, OwnerError>, OwnerError> {
            let conn = tx.connection();
            let row = conn
                .query_row(
                    "SELECT id, csrf_hash, last_seen, rotated_at, expires_at FROM owner_sessions
                     WHERE token_hash = ?1",
                    [token.digest().as_slice()],
                    |r| {
                        Ok((
                            r.get::<_, [u8; 16]>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)?,
                        ))
                    },
                )
                .optional()?;
            let Some((id, csrf_hash, last_seen, rotated_at, expires_at)) = row else {
                return Ok(Err(OwnerError::NoSession));
            };
            let (last_seen, rotated_at, expires_at) = (
                from_sql(last_seen)?,
                from_sql(rotated_at)?,
                from_sql(expires_at)?,
            );
            if now >= expires_at || now >= last_seen.saturating_add(SESSION_IDLE) {
                conn.execute("DELETE FROM owner_sessions WHERE id = ?1", [id.as_slice()])?;
                audit(conn, now, "session-expired", None, None, None, None)?;
                return Ok(Err(OwnerError::NoSession));
            }
            if let Some(presented) = csrf {
                let csrf_ok = presented
                    .and_then(CsrfToken::parse)
                    .is_some_and(|t| t.digest()[..] == csrf_hash[..]);
                if !csrf_ok {
                    return Ok(Err(OwnerError::Csrf));
                }
            }
            let rotated = if now >= rotated_at.saturating_add(SESSION_ROTATE) {
                let fresh = SessionToken::random(entropy)?;
                conn.execute(
                    "UPDATE owner_sessions SET token_hash = ?2, rotated_at = ?3 WHERE id = ?1",
                    params![id.as_slice(), fresh.digest().as_slice(), now_sql],
                )?;
                Some(fresh)
            } else {
                None
            };
            conn.execute(
                "UPDATE owner_sessions SET last_seen = ?2 WHERE id = ?1",
                params![id.as_slice(), now_sql],
            )?;
            Ok(Ok((id, expires_at, rotated)))
        })?
    }

    fn issue(
        &self,
        conn: &Connection,
        entropy: &mut dyn Entropy,
        now: u64,
        scope: ProofScope,
        verifier: Verifier,
        session: Option<&[u8; 16]>,
    ) -> Result<(CeremonyId, [u8; 32], u64), OwnerError> {
        let now_sql = sql_time(now)?;
        let purpose = scope.purpose.as_str();
        conn.execute(
            "DELETE FROM owner_challenges WHERE expires_at <= ?1",
            [now_sql],
        )?;
        match session {
            Some(id) => {
                conn.execute(
                    "DELETE FROM owner_challenges WHERE session = ?1 AND purpose = ?2",
                    params![id.as_slice(), purpose],
                )?;
            }
            None => {
                let pending: i64 = conn.query_row(
                    "SELECT count(*) FROM owner_challenges WHERE session IS NULL AND purpose = ?1",
                    [purpose],
                    |r| r.get(0),
                )?;
                // Refuse rather than evict: evicting would let anyone displace the
                // owner's own pending sign-in or recovery challenge.
                if pending >= MAX_UNBOUND_CHALLENGES {
                    return Err(OwnerError::Busy);
                }
            }
        }
        let ceremony = CeremonyId::random(entropy).map_err(|_| OwnerError::EntropyUnavailable)?;
        let mut nonce = [0; 32];
        entropy
            .fill(&mut nonce)
            .map_err(|_| OwnerError::EntropyUnavailable)?;
        let expires_at = now + CHALLENGE_LIFETIME;
        conn.execute(
            "INSERT INTO owner_challenges
             (id, purpose, verifier, session, action, subject, revision, nonce, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                ceremony.0.as_slice(),
                purpose,
                verifier.as_str(),
                session.map(|s| s.as_slice()),
                scope.action.map(|a| a.as_str()),
                scope.subject.as_ref().map(|d| d.0.as_slice()),
                sql_time(scope.revision)?,
                nonce.as_slice(),
                now_sql,
                sql_time(expires_at)?
            ],
        )?;
        Ok((ceremony, nonce, expires_at))
    }

    fn proof_request(
        &self,
        conn: &Connection,
        entropy: &mut dyn Entropy,
        now: u64,
        scope: ProofScope,
    ) -> Result<ProofRequest, OwnerError> {
        let (ceremony, nonce, expires_at) =
            self.issue(conn, entropy, now, scope, Verifier::OwnerKey, None)?;
        Ok(ProofRequest {
            ceremony,
            scope,
            nonce,
            expires_at,
        })
    }

    fn request_options(
        &self,
        conn: &Connection,
        entropy: &mut dyn Entropy,
        now: u64,
        scope: ProofScope,
        session: Option<&[u8; 16]>,
    ) -> Result<RequestOptions, OwnerError> {
        let (ceremony, nonce, expires_at) =
            self.issue(conn, entropy, now, scope, Verifier::Passkey, session)?;
        let message = owner_proof_message(&self.host, &scope, &nonce, expires_at);
        Ok(RequestOptions {
            ceremony,
            challenge: webauthn_challenge(&message),
            rp_id: self.rp.id().to_owned(),
            allow_credentials: active_ids(conn)?,
            timeout_ms: CHALLENGE_LIFETIME * 1000,
            expires_at,
        })
    }

    fn creation_options(
        &self,
        conn: &Connection,
        entropy: &mut dyn Entropy,
        now: u64,
        digest: ObjectDigest,
        revision: u64,
        session: Option<&[u8; 16]>,
    ) -> Result<CreationOptions, OwnerError> {
        let scope = ProofScope {
            purpose: Purpose::Register,
            action: Some(OwnerAction::RegisterPasskey),
            subject: Some(digest),
            revision,
        };
        let (ceremony, nonce, expires_at) =
            self.issue(conn, entropy, now, scope, Verifier::Passkey, session)?;
        let message = owner_proof_message(&self.host, &scope, &nonce, expires_at);
        Ok(CreationOptions {
            ceremony,
            challenge: webauthn_challenge(&message),
            rp_id: self.rp.id().to_owned(),
            rp_name: "Carrothole",
            user_id: self.user_id,
            user_name: "owner",
            algorithms: [COSE_ES256, COSE_EDDSA],
            exclude_credentials: active_ids(conn)?,
            timeout_ms: CHALLENGE_LIFETIME * 1000,
            expires_at,
        })
    }
}

/// Authenticators without a counter report zero forever. Otherwise the counter
/// must strictly increase; equal or lower values suggest a cloned authenticator.
fn counter_advances(stored: u32, presented: u32) -> bool {
    (stored == 0 && presented == 0) || presented > stored
}

fn command_scope(
    action: OwnerAction,
    subject: ObjectDigest,
    expected_revision: u64,
) -> Result<ProofScope, OwnerError> {
    if action == OwnerAction::RecoverAccess {
        return Err(OwnerError::WrongPurpose);
    }
    Ok(ProofScope {
        purpose: Purpose::Command,
        action: Some(action),
        subject: Some(subject),
        revision: expected_revision,
    })
}

fn expect(challenge: &Challenge, purpose: Purpose, verifier: Verifier) -> Result<(), OwnerError> {
    if challenge.scope.purpose != purpose || challenge.verifier != verifier {
        return Err(OwnerError::WrongPurpose);
    }
    Ok(())
}

fn command_verified(
    conn: &Connection,
    now: u64,
    credential: Option<&[u8]>,
    scope: &ProofScope,
    signer: CommandSigner,
    session: Option<[u8; 16]>,
) -> Result<VerifiedOwnerCommand, OwnerError> {
    let (Some(action), Some(subject)) = (scope.action, scope.subject) else {
        return Err(corrupt());
    };
    audit(
        conn,
        now,
        "command-verified",
        credential,
        Some(action),
        Some(&subject),
        Some(scope.revision),
    )?;
    Ok(VerifiedOwnerCommand::after_owner_verification(
        subject,
        action,
        scope.revision,
        signer,
        session,
    ))
}

impl VerifiedOwnerCommand {
    /// Inside the consumer's own transaction: whether the proof that authorized this
    /// command still holds. The offline owner key is fixed for the process lifetime
    /// (a changed key is applied only at bootstrap); a passkey must still be active.
    pub fn signer_is_active(&self, tx: &Tx<'_>) -> Result<bool, OwnerError> {
        let CommandSigner::Passkey(digest) = self.signer() else {
            return Ok(true);
        };
        let conn = tx.connection();
        let mut statement = conn.prepare(
            "SELECT id, algorithm, public_key FROM owner_credentials WHERE status = 'active'",
        )?;
        let mut rows = statement.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        rows.try_fold(false, |found, row| {
            let (id, algorithm, key) = row?;
            Ok(found || credential_digest(&id, algorithm, &key) == digest)
        })
    }
}

fn consume(
    conn: &Connection,
    ceremony: &CeremonyId,
    now: u64,
) -> Result<Option<Challenge>, OwnerError> {
    let row = conn
        .query_row(
            "SELECT purpose, verifier, session, action, subject, revision, nonce, expires_at
             FROM owner_challenges WHERE id = ?1",
            [ceremony.0.as_slice()],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<[u8; 16]>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<[u8; 32]>>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, [u8; 32]>(6)?,
                    r.get::<_, i64>(7)?,
                ))
            },
        )
        .optional()?;
    let Some((purpose, verifier, session, action, subject, revision, nonce, expires_at)) = row
    else {
        return Ok(None);
    };
    // Consumed before any verification: a failed ceremony cannot be retried.
    conn.execute(CONSUME_CHALLENGE, [ceremony.0.as_slice()])?;
    let expires_at = from_sql(expires_at)?;
    if now >= expires_at {
        return Ok(None);
    }
    let verifier = match verifier.as_str() {
        "passkey" => Verifier::Passkey,
        "owner-key" => Verifier::OwnerKey,
        _ => return Err(corrupt()),
    };
    let action = match action {
        Some(text) => Some(OwnerAction::parse(&text).ok_or_else(corrupt)?),
        None => None,
    };
    Ok(Some(Challenge {
        verifier,
        session,
        scope: ProofScope {
            purpose: Purpose::parse(&purpose).ok_or_else(corrupt)?,
            action,
            subject: subject.map(ObjectDigest),
            revision: from_sql(revision)?,
        },
        nonce,
        expires_at,
    }))
}

fn create_session(
    conn: &Connection,
    entropy: &mut dyn Entropy,
    credential: &[u8],
    now: u64,
) -> Result<NewSession, OwnerError> {
    let now_sql = sql_time(now)?;
    conn.execute(
        "DELETE FROM owner_sessions WHERE expires_at <= ?1 OR last_seen + ?2 <= ?1",
        params![now_sql, SESSION_IDLE as i64],
    )?;
    let mut id = [0; 16];
    entropy
        .fill(&mut id)
        .map_err(|_| OwnerError::EntropyUnavailable)?;
    let token = SessionToken::random(entropy)?;
    let csrf = CsrfToken::random(entropy)?;
    let expires_at = now + SESSION_ABSOLUTE;
    conn.execute(
        "INSERT INTO owner_sessions
         (id, token_hash, csrf_hash, credential, created_at, last_seen, rotated_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?5, ?6)",
        params![
            id.as_slice(),
            token.digest().as_slice(),
            csrf.digest().as_slice(),
            credential,
            now_sql,
            sql_time(expires_at)?
        ],
    )?;
    Ok(NewSession {
        token,
        csrf,
        expires_at,
    })
}

fn record_use(
    conn: &Connection,
    credential: &[u8],
    count: u32,
    now: u64,
) -> Result<(), OwnerError> {
    conn.execute(
        "UPDATE owner_credentials SET sign_count = ?2, last_used_at = ?3 WHERE id = ?1",
        params![credential, count, sql_time(now)?],
    )?;
    Ok(())
}

/// Revoke every active passkey; the schema trigger ends their sessions. Sessions
/// are also cleared directly so none can survive a recovery or key rotation.
fn revoke_all(conn: &Connection, now_sql: i64) -> Result<(), OwnerError> {
    conn.execute(
        "UPDATE owner_credentials SET status = 'revoked', revoked_at = ?1 WHERE status = 'active'",
        [now_sql],
    )?;
    conn.execute("DELETE FROM owner_sessions", [])?;
    Ok(())
}

fn advance_revision(conn: &Connection) -> Result<(), OwnerError> {
    conn.execute("UPDATE owner_state SET revision = revision + 1", [])?;
    Ok(())
}

fn current_revision(conn: &Connection) -> Result<u64, OwnerError> {
    let revision: Option<i64> = conn
        .query_row("SELECT revision FROM owner_state", [], |r| r.get(0))
        .optional()?;
    from_sql(revision.ok_or_else(corrupt)?)
}

fn active_ids(conn: &Connection) -> Result<Vec<Vec<u8>>, OwnerError> {
    let mut statement =
        conn.prepare("SELECT id FROM owner_credentials WHERE status = 'active' ORDER BY id")?;
    let ids = statement
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ids)
}

/// Digest of the active credential set and its revision.
fn credential_set(conn: &Connection) -> Result<(ObjectDigest, u64), OwnerError> {
    let revision = current_revision(conn)?;
    let mut canonical = revision.to_be_bytes().to_vec();
    for id in active_ids(conn)? {
        push_bytes(&mut canonical, &id);
    }
    Ok((ObjectDigest::of("owner-credentials", &canonical), revision))
}

pub(crate) fn credential_digest(id: &[u8], algorithm: i64, key: &[u8]) -> ObjectDigest {
    let mut canonical = Vec::new();
    push_bytes(&mut canonical, id);
    push_bytes(&mut canonical, &algorithm.to_be_bytes());
    push_bytes(&mut canonical, key);
    ObjectDigest::of("owner-credential", &canonical)
}

/// Append an audit record and apply retention: age for every event, and a count
/// cap for failure events only. Credential IDs are stored as digests.
fn audit(
    conn: &Connection,
    now: u64,
    event: &str,
    credential: Option<&[u8]>,
    action: Option<OwnerAction>,
    subject: Option<&ObjectDigest>,
    revision: Option<u64>,
) -> Result<(), OwnerError> {
    conn.execute(
        "DELETE FROM owner_audit WHERE at < ?1",
        [sql_time(now.saturating_sub(AUDIT_RETENTION))?],
    )?;
    let credential: Option<[u8; 32]> = credential.map(|id| Sha256::digest(id).into());
    conn.execute(
        "INSERT INTO owner_audit (at, event, credential, action, subject, revision)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            sql_time(now)?,
            event,
            credential.as_ref().map(|c| c.as_slice()),
            action.map(|a| a.as_str()),
            subject.map(|s| s.0.as_slice()),
            revision.map(sql_time).transpose()?
        ],
    )?;
    if event.starts_with("failed:") {
        conn.execute(PRUNE_FAILURES, [MAX_AUDIT_FAILURES])?;
    }
    Ok(())
}

fn digest32(bytes: Vec<u8>) -> Result<ObjectDigest, OwnerError> {
    <[u8; 32]>::try_from(bytes)
        .map(ObjectDigest)
        .map_err(|_| corrupt())
}

fn corrupt() -> OwnerError {
    OwnerError::Store(StoreError::Database)
}

/// Times are stored as SQLite integers; refuse values that could overflow later
/// additions.
fn sql_time(t: u64) -> Result<i64, OwnerError> {
    i64::try_from(t)
        .ok()
        .filter(|t| *t <= i64::MAX / 2)
        .ok_or(OwnerError::Store(StoreError::Constraint))
}

fn from_sql(t: i64) -> Result<u64, OwnerError> {
    u64::try_from(t).map_err(|_| corrupt())
}

#[cfg(test)]
mod tests {
    use super::counter_advances;

    #[test]
    fn counter_policy_accepts_zero_only_when_never_used_and_otherwise_requires_growth() {
        assert!(counter_advances(0, 0));
        assert!(counter_advances(0, 1));
        assert!(counter_advances(5, 6));
        assert!(!counter_advances(5, 5));
        assert!(!counter_advances(5, 4));
        assert!(!counter_advances(5, 0));
        assert!(!counter_advances(1, 0));
    }
}
