-- Schema version 6: persist owner denial separately from device release while
-- retaining the existing terminal status and route lifecycle constraints.
ALTER TABLE route_requests ADD COLUMN denied INTEGER NOT NULL DEFAULT 0
    CHECK (denied IN (0, 1) AND (denied = 0 OR status = 'released'));

CREATE TRIGGER route_requests_deny_once BEFORE UPDATE OF denied ON route_requests
WHEN NOT (
    OLD.denied = 0 AND NEW.denied = 1
    AND OLD.status = 'awaiting' AND NEW.status = 'released'
)
BEGIN
    SELECT RAISE(ABORT, 'only an awaiting route request may be denied once');
END;
