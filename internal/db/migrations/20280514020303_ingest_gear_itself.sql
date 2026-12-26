-- +goose Up

-- Panoptes can find out by itself that a device is a part of gear that it reads. That's kept like a merge that somebody
-- has decided, so that people see it and can undo it. Then decided_by is empty, and because says what the two had in common:
-- {"mac": "", "engine": "", "heard_by": "", "at": [{"space": "", "ip": "", "left": ""}]}, with "host_key" in place of "mac" and
-- "heard_by" for one without a MAC address. "left" is when something else turned out to be at that address, or when the address was
-- merged again. "along" is the decision that somebody has undone, if this one only had to be taken back for that.
ALTER TABLE device_decisions
    ALTER COLUMN decided_by DROP NOT NULL,
    ADD COLUMN because jsonb,
    ADD CONSTRAINT device_decisions_by_whom CHECK (decided_by IS NOT NULL OR kind = 'merge' AND because IS NOT NULL);
GRANT UPDATE (because) ON device_decisions TO panoptes_app;
CREATE INDEX device_decisions_itself ON device_decisions (org_id, device_id) WHERE decided_by IS NULL AND undone_at IS NULL;

-- For finding where else an SNMP engine answers. The expression has to be the same as in internal/ingest/itself.go.
CREATE INDEX active_services_engine ON active_services (org_id, substring(data FROM '(?n)^engine ID: ([0-9a-f]+)$')) WHERE transport = 'udp' AND port = 161;

-- +goose Down
DROP INDEX active_services_engine;
DROP INDEX device_decisions_itself;
-- Without somebody who decided it, there's no such row in the older version. The devices stay one.
DELETE FROM device_decisions WHERE decided_by IS NULL;
ALTER TABLE device_decisions DROP CONSTRAINT device_decisions_by_whom, DROP COLUMN because, ALTER COLUMN decided_by SET NOT NULL;
