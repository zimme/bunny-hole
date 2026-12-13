-- Schema version 3: durable grants, route requests and authorization (A04).
-- Grants and route requests are immutable apart from their status. Terminal states
-- are enforced here, so no code path (including a delayed callback) can return a
-- revoked or expired object to service. Revocation cascades in the same transaction
-- and queues disconnect or cleanup work for the session and route owners.
-- No column holds a signature, token or cookie. The audit table holds event names,
-- identifiers, digests and revisions only: never destinations or names.

-- Enrollment policy revision. Every owner mutation of an enrollment or its grants
-- advances it by exactly one; owner commands name the revision they were shown.
ALTER TABLE enrollments ADD COLUMN revision INTEGER NOT NULL DEFAULT 0
    CHECK (revision >= 0);

CREATE TRIGGER enrollments_revision_advances BEFORE UPDATE OF revision ON enrollments
WHEN NEW.revision <> OLD.revision + 1
BEGIN
    SELECT RAISE(ABORT, 'enrollment revision must advance by one');
END;

CREATE TRIGGER enrollments_status_advances_revision BEFORE UPDATE OF status ON enrollments
WHEN NEW.status IS NOT OLD.status AND NEW.revision <> OLD.revision + 1
BEGIN
    SELECT RAISE(ABORT, 'enrollment status change must advance its revision');
END;

CREATE TABLE grants (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    enrollment BLOB NOT NULL REFERENCES enrollments (id),
    -- Enrollment revision at which the owner created this grant.
    revision INTEGER NOT NULL CHECK (revision >= 1),
    status TEXT NOT NULL CHECK (status IN ('active', 'expired', 'revoked')),
    protocol TEXT NOT NULL CHECK (protocol IN ('http', 'tcp', 'udp')),
    hostname TEXT CHECK (hostname IS NULL OR length(hostname) BETWEEN 3 AND 253),
    port_low INTEGER CHECK (port_low IS NULL OR port_low BETWEEN 1 AND 65535),
    port_high INTEGER CHECK (port_high IS NULL OR port_high BETWEEN 1 AND 65535),
    consent TEXT NOT NULL CHECK (consent IN ('automatic', 'confirm')),
    private_network INTEGER NOT NULL CHECK (private_network IN (0, 1)),
    persistent INTEGER NOT NULL CHECK (persistent IN (0, 1)),
    max_lifetime INTEGER NOT NULL CHECK (max_lifetime BETWEEN 1 AND 2592000),
    quota INTEGER NOT NULL CHECK (quota BETWEEN 1 AND 64),
    created_at INTEGER NOT NULL CHECK (created_at >= 0),
    expires_at INTEGER NOT NULL,
    -- Enrollment revision at which the grant left 'active'.
    ended_revision INTEGER,
    CHECK (expires_at > created_at),
    CHECK ((protocol = 'http') = (hostname IS NOT NULL)),
    CHECK ((protocol = 'http') = (port_low IS NULL)),
    CHECK ((port_low IS NULL) = (port_high IS NULL)),
    CHECK (port_low IS NULL OR port_low <= port_high),
    CHECK ((status = 'active') = (ended_revision IS NULL))
) STRICT;

CREATE INDEX grants_enrollment ON grants (enrollment, status);
CREATE INDEX grants_active ON grants (protocol, status);

CREATE TRIGGER grants_require_active_enrollment BEFORE INSERT ON grants
WHEN NEW.status <> 'active' OR NOT EXISTS (
    SELECT 1 FROM enrollments WHERE id = NEW.enrollment AND status = 'active'
)
BEGIN
    SELECT RAISE(ABORT, 'grants require an active enrollment');
END;

CREATE TRIGGER grants_per_enrollment_limit BEFORE INSERT ON grants
WHEN (SELECT count(*) FROM grants WHERE enrollment = NEW.enrollment AND status = 'active') >= 64
BEGIN
    SELECT RAISE(ABORT, 'grant limit reached');
END;

-- One active grant per exact hostname or per protocol port, across all enrollments.
-- Ambiguous overlapping policy is never stored.
CREATE TRIGGER grants_no_overlap BEFORE INSERT ON grants
WHEN EXISTS (
    SELECT 1 FROM grants
    WHERE status = 'active' AND protocol = NEW.protocol
      AND (hostname = NEW.hostname
           OR (port_low <= NEW.port_high AND NEW.port_low <= port_high))
)
BEGIN
    SELECT RAISE(ABORT, 'overlapping grant');
END;

CREATE TRIGGER grants_immutable BEFORE UPDATE OF
    id, enrollment, revision, protocol, hostname, port_low, port_high, consent,
    private_network, persistent, max_lifetime, quota, created_at, expires_at
ON grants
BEGIN
    SELECT RAISE(ABORT, 'grant terms are immutable');
END;

-- Active may become expired or revoked. Both are terminal.
CREATE TRIGGER grants_terminal BEFORE UPDATE OF status ON grants
WHEN OLD.status <> 'active' OR NEW.status = 'active'
BEGIN
    SELECT RAISE(ABORT, 'grant state is terminal');
END;

CREATE TRIGGER grants_permanent BEFORE DELETE ON grants
BEGIN
    SELECT RAISE(ABORT, 'grants are ended, never deleted');
END;

CREATE TABLE route_requests (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    digest BLOB NOT NULL UNIQUE CHECK (length(digest) = 32),
    enrollment BLOB NOT NULL REFERENCES enrollments (id),
    grant_id BLOB NOT NULL REFERENCES grants (id),
    -- Device-chosen operation ID and the digest of the exact request it named.
    operation BLOB NOT NULL CHECK (length(operation) = 16),
    intent BLOB NOT NULL CHECK (length(intent) = 32),
    policy_revision INTEGER NOT NULL CHECK (policy_revision >= 0),
    protocol TEXT NOT NULL CHECK (protocol IN ('http', 'tcp', 'udp')),
    hostname TEXT CHECK (hostname IS NULL OR length(hostname) BETWEEN 3 AND 253),
    public_port INTEGER CHECK (public_port IS NULL OR public_port BETWEEN 1 AND 65535),
    scheme TEXT NOT NULL CHECK (scheme IN ('http', 'https', 'tcp', 'udp')),
    address BLOB NOT NULL CHECK (length(address) IN (4, 16)),
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    server_name TEXT CHECK (server_name IS NULL OR length(server_name) BETWEEN 1 AND 253),
    trust_root BLOB CHECK (trust_root IS NULL OR length(trust_root) = 32),
    private_network INTEGER NOT NULL CHECK (private_network IN (0, 1)),
    persistent INTEGER NOT NULL CHECK (persistent IN (0, 1)),
    lifetime INTEGER NOT NULL CHECK (lifetime >= 1),
    status TEXT NOT NULL
        CHECK (status IN ('awaiting', 'approved', 'expired', 'revoked', 'released')),
    created_at INTEGER NOT NULL CHECK (created_at >= 0),
    confirm_by INTEGER,
    expires_at INTEGER NOT NULL,
    CHECK (expires_at > created_at),
    CHECK (confirm_by IS NULL OR (confirm_by > created_at AND confirm_by <= expires_at)),
    CHECK ((protocol = 'http') = (hostname IS NOT NULL)),
    CHECK ((protocol = 'http') = (public_port IS NULL)),
    CHECK ((protocol = 'http') = (scheme IN ('http', 'https'))),
    CHECK (protocol = 'http' OR scheme = protocol),
    CHECK ((scheme = 'https') = (server_name IS NOT NULL)),
    CHECK ((scheme = 'https') = (trust_root IS NOT NULL)),
    UNIQUE (enrollment, operation)
) STRICT;

CREATE INDEX route_requests_grant ON route_requests (grant_id, status);
CREATE INDEX route_requests_enrollment ON route_requests (enrollment, status);
-- An open request holds its exact public binding.
CREATE UNIQUE INDEX route_requests_open_hostname ON route_requests (hostname)
WHERE status IN ('awaiting', 'approved') AND hostname IS NOT NULL;
CREATE UNIQUE INDEX route_requests_open_port ON route_requests (protocol, public_port)
WHERE status IN ('awaiting', 'approved') AND public_port IS NOT NULL;

CREATE TRIGGER route_requests_require_active_grant BEFORE INSERT ON route_requests
WHEN NEW.status NOT IN ('awaiting', 'approved') OR NOT EXISTS (
    SELECT 1 FROM grants g JOIN enrollments e ON e.id = g.enrollment
    WHERE g.id = NEW.grant_id AND g.enrollment = NEW.enrollment
      AND g.status = 'active' AND e.status = 'active'
      AND g.protocol = NEW.protocol
)
BEGIN
    SELECT RAISE(ABORT, 'route requests require an active grant');
END;

CREATE TRIGGER route_requests_immutable BEFORE UPDATE OF
    id, digest, enrollment, grant_id, operation, intent, policy_revision, protocol,
    hostname, public_port, scheme, address, port, server_name, trust_root,
    private_network, persistent, lifetime, created_at, confirm_by, expires_at
ON route_requests
BEGIN
    SELECT RAISE(ABORT, 'route requests are immutable');
END;

-- awaiting → approved | expired | revoked | released; approved → expired | revoked |
-- released. Expired, revoked and released are terminal.
CREATE TRIGGER route_requests_transition BEFORE UPDATE OF status ON route_requests
WHEN NOT (
    (OLD.status = 'awaiting' AND NEW.status IN ('approved', 'expired', 'revoked', 'released'))
    OR (OLD.status = 'approved' AND NEW.status IN ('expired', 'revoked', 'released'))
)
BEGIN
    SELECT RAISE(ABORT, 'route request state is terminal');
END;

CREATE TRIGGER route_requests_approval_requires_active_grant
BEFORE UPDATE OF status ON route_requests
WHEN OLD.status = 'awaiting' AND NEW.status = 'approved' AND NOT EXISTS (
    SELECT 1 FROM grants g JOIN enrollments e ON e.id = g.enrollment
    WHERE g.id = NEW.grant_id AND g.status = 'active' AND e.status = 'active'
)
BEGIN
    SELECT RAISE(ABORT, 'approval requires an active grant');
END;

-- Only ended requests may be purged (retention).
CREATE TRIGGER route_requests_delete_ended_only BEFORE DELETE ON route_requests
WHEN OLD.status IN ('awaiting', 'approved')
BEGIN
    SELECT RAISE(ABORT, 'open route requests cannot be deleted');
END;

-- Durable work for the session owner (disconnect) and route owner (cleanup).
CREATE TABLE policy_work (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL CHECK (kind IN ('disconnect', 'cleanup')),
    enrollment BLOB NOT NULL CHECK (length(enrollment) = 16),
    request BLOB CHECK (request IS NULL OR length(request) = 16),
    revision INTEGER NOT NULL CHECK (revision >= 0),
    CHECK ((kind = 'cleanup') = (request IS NOT NULL))
) STRICT;

-- At most one cleanup item per request, however often it is queued.
CREATE UNIQUE INDEX policy_work_cleanup_once ON policy_work (request) WHERE kind = 'cleanup';
CREATE INDEX policy_work_enrollment ON policy_work (enrollment, kind);

CREATE TRIGGER policy_work_immutable BEFORE UPDATE ON policy_work
BEGIN
    SELECT RAISE(ABORT, 'policy work is immutable');
END;

-- Leaving 'approved' always queues cleanup of whatever the route owner built.
CREATE TRIGGER route_requests_queue_cleanup AFTER UPDATE OF status ON route_requests
WHEN OLD.status = 'approved' AND NEW.status <> 'approved'
BEGIN
    INSERT OR IGNORE INTO policy_work (kind, enrollment, request, revision)
    VALUES ('cleanup', NEW.enrollment, NEW.id,
            (SELECT revision FROM enrollments WHERE id = NEW.enrollment));
END;

-- Ending a grant ends its open requests in the same transaction.
CREATE TRIGGER grants_end_requests AFTER UPDATE OF status ON grants
WHEN NEW.status <> 'active'
BEGIN
    UPDATE route_requests
    SET status = CASE NEW.status WHEN 'revoked' THEN 'revoked' ELSE 'expired' END
    WHERE grant_id = NEW.id AND status IN ('awaiting', 'approved');
END;

-- Revoking an enrollment ends every grant (and so every open request) and queues a
-- disconnect of its live session, in the revoking transaction.
CREATE TRIGGER enrollments_revoke_policy AFTER UPDATE OF status ON enrollments
WHEN NEW.status = 'revoked' AND OLD.status <> 'revoked'
BEGIN
    UPDATE grants SET status = 'revoked', ended_revision = NEW.revision
    WHERE enrollment = NEW.id AND status = 'active';
    INSERT INTO policy_work (kind, enrollment, request, revision)
    SELECT 'disconnect', NEW.id, NULL, NEW.revision WHERE OLD.status = 'active';
END;

-- Policy audit. Event names, opaque IDs, digests and revisions only.
CREATE TABLE policy_audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL CHECK (at >= 0),
    event TEXT NOT NULL CHECK (length(event) BETWEEN 1 AND 64),
    actor TEXT NOT NULL CHECK (actor IN ('owner-key', 'passkey', 'device')),
    enrollment BLOB NOT NULL CHECK (length(enrollment) = 16),
    subject BLOB CHECK (subject IS NULL OR length(subject) = 32),
    revision INTEGER NOT NULL CHECK (revision >= 0)
) STRICT;

CREATE INDEX policy_audit_at ON policy_audit (at);
CREATE INDEX policy_audit_device ON policy_audit (enrollment, seq) WHERE actor = 'device';

CREATE TRIGGER policy_audit_append_only BEFORE UPDATE ON policy_audit
BEGIN
    SELECT RAISE(ABORT, 'audit records are append-only');
END;

-- Durable high-water mark of the trusted clock seen by policy writes. It never moves
-- back. Writes more than the documented bound ahead of it are refused, and retention
-- purges are measured from it, so one wrong clock reading cannot purge history.
CREATE TABLE policy_clock (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    high_water INTEGER NOT NULL CHECK (high_water >= 0)
) STRICT;

CREATE TRIGGER policy_clock_monotonic BEFORE UPDATE OF high_water ON policy_clock
WHEN NEW.high_water < OLD.high_water
BEGIN
    SELECT RAISE(ABORT, 'policy clock never moves back');
END;
