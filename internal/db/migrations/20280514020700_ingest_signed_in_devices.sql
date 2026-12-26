-- Starts from: constraint:device_names.device_names_source_check 8053dee74cf8
-- +goose Up
-- Which devices are in the inventory because somebody was let into the network on them, for a day. Somebody who may sign in could make up
-- any number of MAC addresses, so each account and each server can only bring so many a day.
CREATE TABLE signin_newcomers (
    org_id       text    NOT NULL,
    day          date    NOT NULL,
    mac          macaddr NOT NULL,
    server_id    text    NOT NULL,
    identity_key text    NOT NULL,
    PRIMARY KEY (org_id, day, mac),
    FOREIGN KEY (org_id, server_id) REFERENCES signin_servers ON DELETE CASCADE
);
CREATE INDEX signin_newcomers_server ON signin_newcomers (org_id, server_id, day);
GRANT SELECT, INSERT, UPDATE, DELETE ON signin_newcomers TO panoptes_app;
INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
    ('signin_newcomers', 'goes', 0, 't.mac IN (SELECT mac FROM macs)', '');

-- What was let in and waits is gone through every two minutes, by MAC address, whichever server it's from.
CREATE INDEX signin_waiting_let_in ON signin_waiting (org_id, mac) WHERE record->>'Event' = '6272';

-- Whether all that's known of a device is that somebody has signed in to the network on it: no eye, switch or router has seen it.
CREATE FUNCTION only_signed_in(p_org text, p_device text) RETURNS boolean
LANGUAGE sql STABLE
AS $$
    SELECT coalesce(bool_or(jsonb_path_exists(m.presence, '$[*].sources[*] ? (@.method == "sign_in")'))
        AND NOT bool_or(jsonb_path_exists(m.presence, '$[*].sources[*] ? (@.method != "sign_in")')), false)
    FROM device_macs m WHERE m.org_id = p_org AND m.device_id = p_device
$$;
GRANT EXECUTE ON FUNCTION only_signed_in(text, text) TO panoptes_app;

-- What a computer is called, by the account that it has signed in to the network with.
ALTER TABLE device_names DROP CONSTRAINT device_names_source_check;
ALTER TABLE device_names ADD CONSTRAINT device_names_source_check CHECK (source IN ('user', 'dhcp', 'lease', 'sign_in', 'mdns', 'netbios', 'rdns'));

-- +goose Down
-- With a new version, the search looks at these devices again.
WITH gone AS (DELETE FROM device_names WHERE source = 'sign_in' RETURNING org_id, device_id)
UPDATE devices d SET version = version + 1 WHERE (d.org_id, d.device_id) IN (SELECT org_id, device_id FROM gone);
ALTER TABLE device_names DROP CONSTRAINT device_names_source_check;
ALTER TABLE device_names ADD CONSTRAINT device_names_source_check CHECK (source IN ('user', 'dhcp', 'lease', 'mdns', 'netbios', 'rdns'));
DROP FUNCTION only_signed_in(text, text);
DROP INDEX signin_waiting_let_in;
DELETE FROM device_stores WHERE table_name = 'signin_newcomers';
DROP TABLE signin_newcomers;
