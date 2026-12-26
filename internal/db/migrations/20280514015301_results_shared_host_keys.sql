-- The same SSH host key on several devices: machines that were cloned, or whose image came with one. Whoever has one of them
-- can pass for all the others.

-- +goose Up

-- Which devices share a key right now. internal/results keeps this up to date, and the search index has it. Several addresses of one
-- piece of gear and the parts of a pair of switches don't count: see shared_keys.go.
CREATE TABLE shared_host_keys (
    org_id      text    NOT NULL,
    device_id   text    NOT NULL,
    fingerprint text    NOT NULL, -- as in panoptes.enrich.v1.Ssh
    -- How many other devices have it.
    others      integer NOT NULL CHECK (others > 0),
    PRIMARY KEY (org_id, device_id, fingerprint),
    FOREIGN KEY (org_id, device_id) REFERENCES devices
);
GRANT SELECT, INSERT, UPDATE, DELETE ON shared_host_keys TO panoptes_app;

-- What finds the devices with a key. The expression is inventory.HostKey's.
CREATE INDEX active_services_host_key ON active_services (org_id, (substring(data FROM '(?n)^Fingerprint: (SHA256:[0-9A-Za-z+/=]+)$'))) WHERE protocol = 'ssh';

-- +goose StatementBegin
DO $do$ BEGIN
    IF to_regclass('public.device_stores') IS NOT NULL THEN
        INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
            ('shared_host_keys', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$) ON CONFLICT DO NOTHING;
    END IF;
END $do$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $do$ BEGIN
    IF to_regclass('public.device_stores') IS NOT NULL THEN
        DELETE FROM device_stores WHERE table_name = 'shared_host_keys';
    END IF;
END $do$;
-- +goose StatementEnd
DROP INDEX active_services_host_key;
DROP TABLE shared_host_keys;
