-- Schema version 4: durable session generations (A05).
-- One host-wide counter. Every session issuance takes the next value in the same
-- transaction as its final active-enrollment check, so generations strictly increase
-- across restarts and no generation is ever issued twice.
CREATE TABLE session_generation (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    high_water INTEGER NOT NULL CHECK (high_water BETWEEN 1 AND 4611686018427387903)
);

CREATE TRIGGER session_generation_advances BEFORE UPDATE ON session_generation
WHEN NEW.high_water <= OLD.high_water
BEGIN
    SELECT RAISE(ABORT, 'session generation must increase');
END;

CREATE TRIGGER session_generation_kept BEFORE DELETE ON session_generation
BEGIN
    SELECT RAISE(ABORT, 'session generation cannot be deleted');
END;
