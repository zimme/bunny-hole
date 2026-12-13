-- Schema version 5: route reservations and renewable temporary leases (A06).
-- Bindings remain unique through cleanup and quarantine, even after the policy
-- request has ended. A reservation is removed only after cleanup acknowledgement
-- and the quarantine deadline has passed.
CREATE TABLE route_reservations (
    request BLOB PRIMARY KEY REFERENCES route_requests (id),
    protocol TEXT NOT NULL CHECK (protocol IN ('http', 'tcp', 'udp')),
    hostname TEXT CHECK (hostname IS NULL OR length(hostname) BETWEEN 3 AND 253),
    public_port INTEGER CHECK (public_port IS NULL OR public_port BETWEEN 1 AND 65535),
    persistent INTEGER NOT NULL CHECK (persistent IN (0, 1)),
    state TEXT NOT NULL CHECK (state IN ('pending', 'provisioning', 'ready', 'offline', 'retiring', 'failed')),
    session_generation INTEGER CHECK (session_generation IS NULL OR session_generation > 0),
    local_bound INTEGER NOT NULL DEFAULT 0 CHECK (local_bound IN (0, 1)),
    ingress_verified INTEGER NOT NULL DEFAULT 0 CHECK (ingress_verified IN (0, 1)),
    lease_expires_at INTEGER,
    quarantine_until INTEGER,
    CHECK ((protocol = 'http') = (hostname IS NOT NULL)),
    CHECK ((protocol = 'http') = (public_port IS NULL)),
    CHECK ((state = 'ready') = (session_generation IS NOT NULL AND local_bound = 1 AND ingress_verified = 1)),
    CHECK (state <> 'ready' OR persistent = 1 OR lease_expires_at IS NOT NULL),
    CHECK (state <> 'retiring' OR (local_bound = 0 AND ingress_verified = 0 AND quarantine_until IS NOT NULL)),
    CHECK (quarantine_until IS NULL OR state = 'retiring')
) STRICT;

CREATE UNIQUE INDEX route_reservations_hostname ON route_reservations (hostname)
    WHERE hostname IS NOT NULL;
CREATE UNIQUE INDEX route_reservations_port ON route_reservations (protocol, public_port)
    WHERE public_port IS NOT NULL;

CREATE TRIGGER route_reservations_immutable_binding BEFORE UPDATE OF
    request, protocol, hostname, public_port, persistent ON route_reservations
BEGIN
    SELECT RAISE(ABORT, 'route reservation binding is immutable');
END;

CREATE TRIGGER route_reservations_no_delete BEFORE DELETE ON route_reservations
WHEN OLD.state <> 'retiring' OR OLD.quarantine_until IS NULL
BEGIN
    SELECT RAISE(ABORT, 'route reservation cleanup and quarantine required');
END;

CREATE TRIGGER route_reservations_request_must_be_open BEFORE INSERT ON route_reservations
WHEN NOT EXISTS (SELECT 1 FROM route_requests r WHERE r.id = NEW.request AND r.status = 'approved')
BEGIN
    SELECT RAISE(ABORT, 'reservation requires approved request');
END;
