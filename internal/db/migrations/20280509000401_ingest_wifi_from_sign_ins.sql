-- +goose Up
-- Which Wi-Fi a device has signed in to last. With a wireless sign-in, the access point says the Wi-Fi's name to the server
-- (RFC 3580, 3.20), so nobody has to type it. One without a name changes nothing here.
CREATE TABLE signin_wifi (
    org_id      text        NOT NULL,
    mac         macaddr     NOT NULL,
    -- Who has reported it. The row goes with the server, and the next sign-in brings it back.
    server_id   text        NOT NULL,
    -- An SSID has up to 32 bytes.
    name        text        NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 32),
    -- The first sign-in to that Wi-Fi without one to another in between.
    since       timestamptz NOT NULL,
    last_at     timestamptz NOT NULL,
    -- Windows' number and full time of the last one, as in signin_days: only a newer one counts.
    number      bigint      NOT NULL,
    ticks       bigint      NOT NULL,
    -- What asked for the device: an access point, or what speaks for several of them.
    nas         text        NOT NULL,
    nas_address inet,
    PRIMARY KEY (org_id, mac),
    FOREIGN KEY (org_id, server_id) REFERENCES signin_servers ON DELETE CASCADE
);
-- For servers that are deleted.
CREATE INDEX signin_wifi_server ON signin_wifi (org_id, server_id);
CREATE INDEX signin_wifi_age ON signin_wifi (last_at);
GRANT SELECT, INSERT, UPDATE, DELETE ON signin_wifi TO panoptes_app;
INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
    ('signin_wifi', 'goes', 0, 't.mac IN (SELECT mac FROM macs)', '');

-- +goose Down
DELETE FROM device_stores WHERE table_name = 'signin_wifi';
DROP TABLE signin_wifi;
