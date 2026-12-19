-- Schema version 8: allow transactional reservation ownership transfer during atomic
-- persistent HTTP route replacement while keeping bindings immutable.
DROP TRIGGER route_reservations_immutable_binding;

CREATE TRIGGER route_reservations_immutable_binding BEFORE UPDATE OF
    protocol, hostname, public_port, persistent ON route_reservations
BEGIN
    SELECT RAISE(ABORT, 'route reservation binding is immutable');
END;

CREATE TRIGGER route_reservations_transfer_checked BEFORE UPDATE OF request ON route_reservations
WHEN NEW.request <> OLD.request AND NOT (
    OLD.protocol = 'http'
    AND OLD.persistent = 1
    AND OLD.state = 'ready'
    AND OLD.quarantine_until IS NULL
    AND NEW.state = 'ready'
    AND NEW.quarantine_until IS NULL
    AND NEW.local_bound = 1
    AND NEW.ingress_verified = 1
    AND NEW.session_generation IS NOT NULL
    AND NEW.session_generation = OLD.session_generation
    AND EXISTS (
        SELECT 1
        FROM route_requests old_r
        JOIN route_requests new_r ON new_r.id = NEW.request
        JOIN grants g ON g.id = old_r.grant_id
        JOIN enrollments e ON e.id = old_r.enrollment
        WHERE old_r.id = OLD.request
          AND old_r.status = 'released'
          AND old_r.protocol = 'http'
          AND old_r.persistent = 1
          AND old_r.hostname = OLD.hostname
          AND new_r.status = 'approved'
          AND new_r.protocol = 'http'
          AND new_r.persistent = 1
          AND new_r.hostname = OLD.hostname
          AND new_r.enrollment = old_r.enrollment
          AND new_r.grant_id = old_r.grant_id
          AND g.status = 'active'
          AND g.protocol = 'http'
          AND g.dynamic_http = 0
          AND g.consent = 'automatic'
          AND g.persistent = 1
          AND g.hostname = OLD.hostname
          AND e.status = 'active'
    )
)
BEGIN
    SELECT RAISE(ABORT, 'route reservation transfer requires matching active persistent HTTP replacement');
END;
