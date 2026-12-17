-- A trusted HTTP grant stores its approved zone in hostname. Route requests still
-- store their exact binding and use the same expiry and revocation path as other grants.
ALTER TABLE grants ADD COLUMN dynamic_http INTEGER NOT NULL DEFAULT 0
    CHECK (dynamic_http IN (0, 1)
        AND (dynamic_http = 0 OR (protocol = 'http' AND consent = 'automatic'
             AND private_network = 0 AND persistent = 0)));

CREATE UNIQUE INDEX grants_one_active_dynamic_http_per_enrollment ON grants (enrollment)
WHERE dynamic_http = 1 AND status = 'active';

CREATE TRIGGER grants_dynamic_http_immutable BEFORE UPDATE OF dynamic_http ON grants
BEGIN
    SELECT RAISE(ABORT, 'grant terms are immutable');
END;

DROP TRIGGER grants_no_overlap;

CREATE TRIGGER grants_no_overlap BEFORE INSERT ON grants
WHEN NEW.dynamic_http = 0 AND EXISTS (
    SELECT 1 FROM grants
    WHERE status = 'active' AND dynamic_http = 0 AND protocol = NEW.protocol
      AND (hostname = NEW.hostname
           OR (port_low <= NEW.port_high AND NEW.port_low <= port_high))
)
BEGIN
    SELECT RAISE(ABORT, 'overlapping grant');
END;
