-- Schema version 2: owner access (A03). The offline owner key binding, passkey
-- credentials, one-use challenges, server-side owner sessions and owner audit.
-- No column holds a raw session token, CSRF token, signature or cookie: sessions
-- store SHA-256 digests only, and challenges are deleted when consumed.

CREATE TABLE owner_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    public_key BLOB NOT NULL CHECK (length(public_key) = 32),
    -- Credential-set revision: advances on every passkey or owner key change.
    revision INTEGER NOT NULL CHECK (revision >= 0)
) STRICT;

CREATE TRIGGER owner_state_revision_monotonic BEFORE UPDATE OF revision ON owner_state
WHEN NEW.revision <= OLD.revision
BEGIN
    SELECT RAISE(ABORT, 'owner revision must advance');
END;

CREATE TRIGGER owner_state_permanent BEFORE DELETE ON owner_state
BEGIN
    SELECT RAISE(ABORT, 'owner state is permanent');
END;

CREATE TABLE owner_credentials (
    id BLOB PRIMARY KEY CHECK (length(id) BETWEEN 16 AND 1023),
    algorithm INTEGER NOT NULL CHECK (algorithm IN (-7, -8)),
    public_key BLOB NOT NULL,
    sign_count INTEGER NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at INTEGER NOT NULL CHECK (created_at >= 0),
    last_used_at INTEGER,
    revoked_at INTEGER,
    CHECK ((algorithm = -7 AND length(public_key) = 65)
        OR (algorithm = -8 AND length(public_key) = 32)),
    CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
) STRICT;

CREATE TRIGGER owner_credentials_identity_immutable
BEFORE UPDATE OF id, algorithm, public_key, created_at ON owner_credentials
BEGIN
    SELECT RAISE(ABORT, 'credential identity is immutable');
END;

-- Revocation is terminal, and a removed credential ID can never be registered again.
CREATE TRIGGER owner_credentials_revocation_terminal
BEFORE UPDATE OF status ON owner_credentials
WHEN OLD.status = 'revoked'
BEGIN
    SELECT RAISE(ABORT, 'credential revocation is terminal');
END;

CREATE TRIGGER owner_credentials_permanent BEFORE DELETE ON owner_credentials
BEGIN
    SELECT RAISE(ABORT, 'credentials are revoked, never deleted');
END;

CREATE TRIGGER owner_credentials_counter_monotonic
BEFORE UPDATE OF sign_count ON owner_credentials
WHEN NEW.sign_count < OLD.sign_count
BEGIN
    SELECT RAISE(ABORT, 'signature counter must not decrease');
END;

CREATE TABLE owner_sessions (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    token_hash BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    csrf_hash BLOB NOT NULL CHECK (length(csrf_hash) = 32),
    credential BLOB NOT NULL REFERENCES owner_credentials (id),
    created_at INTEGER NOT NULL CHECK (created_at >= 0),
    last_seen INTEGER NOT NULL,
    rotated_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    CHECK (expires_at > created_at)
) STRICT;

CREATE INDEX owner_sessions_credential ON owner_sessions (credential);

CREATE TRIGGER owner_sessions_active_credential BEFORE INSERT ON owner_sessions
WHEN NOT EXISTS (
    SELECT 1 FROM owner_credentials WHERE id = NEW.credential AND status = 'active'
)
BEGIN
    SELECT RAISE(ABORT, 'session requires an active credential');
END;

-- Revoking a credential ends every session it created, in the same transaction.
CREATE TRIGGER owner_credentials_revoke_sessions AFTER UPDATE OF status ON owner_credentials
WHEN NEW.status = 'revoked'
BEGIN
    DELETE FROM owner_sessions WHERE credential = NEW.id;
END;

CREATE TABLE owner_challenges (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    purpose TEXT NOT NULL CHECK (purpose IN ('sign-in', 'register', 'command', 'recovery')),
    verifier TEXT NOT NULL CHECK (verifier IN ('passkey', 'owner-key')),
    session BLOB REFERENCES owner_sessions (id) ON DELETE CASCADE,
    action TEXT CHECK (action IS NULL OR length(action) BETWEEN 1 AND 64),
    subject BLOB CHECK (subject IS NULL OR length(subject) = 32),
    revision INTEGER NOT NULL CHECK (revision >= 0),
    nonce BLOB NOT NULL UNIQUE CHECK (length(nonce) = 32),
    created_at INTEGER NOT NULL CHECK (created_at >= 0),
    expires_at INTEGER NOT NULL,
    CHECK (expires_at > created_at),
    CHECK (purpose <> 'recovery' OR verifier = 'owner-key'),
    CHECK (purpose NOT IN ('sign-in', 'register') OR verifier = 'passkey'),
    CHECK (purpose <> 'command' OR verifier <> 'passkey' OR session IS NOT NULL)
) STRICT;

CREATE INDEX owner_challenges_expiry ON owner_challenges (expires_at);
CREATE INDEX owner_challenges_session ON owner_challenges (session);

CREATE TRIGGER owner_challenges_immutable BEFORE UPDATE ON owner_challenges
BEGIN
    SELECT RAISE(ABORT, 'challenges are immutable');
END;

-- Owner audit. Holds event names, digests and revisions only: never signatures,
-- cookies, CSRF tokens, challenges or raw credential IDs.
CREATE TABLE owner_audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL CHECK (at >= 0),
    event TEXT NOT NULL CHECK (length(event) BETWEEN 1 AND 64),
    credential BLOB CHECK (credential IS NULL OR length(credential) = 32),
    action TEXT CHECK (action IS NULL OR length(action) BETWEEN 1 AND 64),
    subject BLOB CHECK (subject IS NULL OR length(subject) = 32),
    revision INTEGER CHECK (revision IS NULL OR revision >= 0)
) STRICT;

CREATE INDEX owner_audit_at ON owner_audit (at);
-- Failure events are capped by count separately; this index keeps that cheap.
CREATE INDEX owner_audit_failures ON owner_audit (seq) WHERE event LIKE 'failed:%';

CREATE TRIGGER owner_audit_append_only BEFORE UPDATE ON owner_audit
BEGIN
    SELECT RAISE(ABORT, 'audit records are append-only');
END;
