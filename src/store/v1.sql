-- Schema version 1: host identity binding and device enrollments.
CREATE TABLE host_identity (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    public_key BLOB NOT NULL CHECK (length(public_key) = 32)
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
    public_key BLOB NOT NULL UNIQUE CHECK (length(public_key) = 32),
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

-- Pending may become active or revoked; active may become revoked. Revoked is
-- terminal and nothing returns to pending.
CREATE TRIGGER enrollments_transition BEFORE UPDATE OF status ON enrollments
WHEN OLD.status = 'revoked' OR NEW.status = 'pending'
BEGIN
    SELECT RAISE(ABORT, 'invalid enrollment transition');
END;
