-- Schema version 1: host identity binding and device enrollments.
CREATE TABLE host_identity (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    public_key BLOB NOT NULL CHECK (length(public_key) = 1984)
) STRICT;

CREATE TRIGGER host_identity_immutable BEFORE UPDATE ON host_identity
BEGIN
    SELECT RAISE(ABORT, 'host identity is immutable');
END;

CREATE TRIGGER host_identity_permanent BEFORE DELETE ON host_identity
BEGIN
    SELECT RAISE(ABORT, 'host identity is immutable');
END;

CREATE TABLE enrollments (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    public_key BLOB NOT NULL UNIQUE CHECK (length(public_key) = 1984),
    label TEXT NOT NULL CHECK (length(label) BETWEEN 1 AND 64),
    status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'revoked')),
    created_at INTEGER NOT NULL CHECK (created_at >= 0),
    expires_at INTEGER,
    CHECK ((status = 'pending') = (expires_at IS NOT NULL)),
    CHECK (expires_at IS NULL OR expires_at > created_at)
) STRICT;

CREATE INDEX enrollments_pending ON enrollments (status, expires_at);

CREATE TRIGGER enrollments_identity_immutable
BEFORE UPDATE OF id, public_key, label, created_at ON enrollments
BEGIN
    SELECT RAISE(ABORT, 'enrollment identity is immutable');
END;

-- The deadline can only be cleared when the record leaves pending (the table CHECK
-- requires that); it can never be extended or moved.
CREATE TRIGGER enrollments_deadline_immutable
BEFORE UPDATE OF expires_at ON enrollments
WHEN NEW.expires_at IS NOT NULL AND NEW.expires_at IS NOT OLD.expires_at
BEGIN
    SELECT RAISE(ABORT, 'enrollment deadline is immutable');
END;

-- Only pending records may be removed (expiry purge). The store enables
-- recursive_triggers so INSERT OR REPLACE deletions also reach this trigger.
CREATE TRIGGER enrollments_delete_pending_only BEFORE DELETE ON enrollments
WHEN OLD.status <> 'pending'
BEGIN
    SELECT RAISE(ABORT, 'only pending enrollments may be deleted');
END;

-- Append-only record of every revoked key. It survives any enrollment row change
-- and blocks a new enrollment for that key.
CREATE TABLE revoked_keys (
    public_key BLOB PRIMARY KEY CHECK (length(public_key) = 1984),
    revoked_at_enrollment BLOB NOT NULL CHECK (length(revoked_at_enrollment) = 16)
) STRICT;

CREATE TRIGGER revoked_keys_immutable BEFORE UPDATE ON revoked_keys
BEGIN
    SELECT RAISE(ABORT, 'revoked keys are append-only');
END;

CREATE TRIGGER revoked_keys_permanent BEFORE DELETE ON revoked_keys
BEGIN
    SELECT RAISE(ABORT, 'revoked keys are append-only');
END;

CREATE TRIGGER enrollments_revoked_key_blocked BEFORE INSERT ON enrollments
WHEN EXISTS (SELECT 1 FROM revoked_keys WHERE public_key = NEW.public_key)
BEGIN
    SELECT RAISE(ABORT, 'key is revoked');
END;

CREATE TRIGGER enrollments_record_revocation AFTER UPDATE OF status ON enrollments
WHEN NEW.status = 'revoked' AND OLD.status <> 'revoked'
BEGIN
    INSERT INTO revoked_keys (public_key, revoked_at_enrollment)
    VALUES (NEW.public_key, NEW.id);
END;

-- Pending may become active or revoked; active may become revoked. Revoked is
-- terminal and nothing returns to pending.
CREATE TRIGGER enrollments_transition BEFORE UPDATE OF status ON enrollments
WHEN OLD.status = 'revoked' OR NEW.status = 'pending'
BEGIN
    SELECT RAISE(ABORT, 'invalid enrollment transition');
END;
