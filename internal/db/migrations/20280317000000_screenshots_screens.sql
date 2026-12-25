-- +goose Up
ALTER TABLE enrichment_jobs ADD COLUMN screen_grant uuid, ADD COLUMN camera_grant uuid,
    ADD COLUMN screen_ports integer[], ADD COLUMN camera_ports integer[];
CREATE INDEX picture_jobs ON enrichment_jobs (org_id, device_id, address_space_id, issued_at);
-- This copy follows a service when a device is split.
ALTER TABLE active_services ADD COLUMN picture_issued_at timestamptz;

-- What people have decided about pictures of a device, besides those of its web pages. A picture of a VNC screen needs
-- somebody's word for each device: some servers end when a viewer leaves, or disconnect whoever is watching, and
-- nothing tells them apart beforehand. Without a row, that's no. For a camera, it's what picture_settings says.
CREATE TABLE picture_choices (
    org_id    text        NOT NULL,
    device_id text        NOT NULL,
    kind      text        NOT NULL CHECK (kind IN ('vnc', 'camera')),
    allowed   boolean     NOT NULL,
    revision uuid NOT NULL DEFAULT gen_random_uuid(),
    said_by   text        NOT NULL,
    said_at   timestamptz NOT NULL,
    PRIMARY KEY (org_id, device_id, kind),
    FOREIGN KEY (org_id, device_id) REFERENCES devices
);
GRANT SELECT, INSERT, UPDATE, DELETE ON picture_choices TO panoptes_app;

-- The same for all devices that nobody has decided about. There's none for VNC. Without a row, that's no.
CREATE TABLE picture_settings (
    org_id  text        NOT NULL REFERENCES organizations,
    kind    text        NOT NULL CHECK (kind IN ('camera')),
    allowed boolean     NOT NULL,
    revision uuid NOT NULL DEFAULT gen_random_uuid(),
    said_by text        NOT NULL,
    said_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, kind)
);
GRANT SELECT, INSERT, UPDATE ON picture_settings TO panoptes_app;

-- What came of the last look at each VNC screen.
CREATE TABLE screen_looks (
    org_id           text        NOT NULL,
    device_id        text        NOT NULL,
    address_space_id text        NOT NULL,
    port             integer     NOT NULL CHECK (port BETWEEN 1 AND 65535),
    ip               inet        NOT NULL,
    outcome          text        NOT NULL CHECK (outcome IN ('seen', 'password', 'turned_away', 'failed')),
    -- The server has noticed the viewer, so it may have ended because of it.
    viewed           boolean     NOT NULL,
    reason           text        NOT NULL DEFAULT '',
    width            integer     NOT NULL DEFAULT 0,
    height           integer     NOT NULL DEFAULT 0,
    looked_at        timestamptz NOT NULL,
    job_id           text        NOT NULL,
    -- What the next scan found: the port was still open, or it wasn't. In the second case, nobody looks again until a
    -- person has allowed it once more. NULL: there was none yet that could tell.
    still_there      boolean,
    PRIMARY KEY (org_id, device_id, address_space_id, port),
    FOREIGN KEY (org_id, device_id) REFERENCES devices,
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces ON DELETE CASCADE
);
GRANT SELECT, INSERT, UPDATE, DELETE ON screen_looks TO panoptes_app;

-- What came of asking each camera for a picture the last time.
CREATE TABLE camera_looks (
    org_id           text        NOT NULL,
    device_id        text        NOT NULL,
    address_space_id text        NOT NULL,
    port             integer     NOT NULL CHECK (port BETWEEN 1 AND 65535),
    -- login: nobody asks again until a person says so.
    outcome          text        NOT NULL CHECK (outcome IN ('seen', 'login', 'no_stream', 'no_decoder', 'unknown_format', 'failed')),
    codec            text        NOT NULL DEFAULT '',
    looked_at        timestamptz NOT NULL,
    PRIMARY KEY (org_id, device_id, address_space_id, port),
    FOREIGN KEY (org_id, device_id) REFERENCES devices,
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces ON DELETE CASCADE
);
GRANT SELECT, INSERT, UPDATE, DELETE ON camera_looks TO panoptes_app;

-- Nothing hides or deletes a device by itself that people have decided something about. The rest is as it was.
CREATE OR REPLACE FUNCTION is_kept(p_org text, p_device text) RETURNS boolean
LANGUAGE sql STABLE
AS $$
    SELECT EXISTS (SELECT 1 FROM devices d WHERE d.org_id = p_org AND d.device_id = p_device AND (d.known OR d.notes <> '' OR d.kind = 'infrastructure'))
        OR EXISTS (SELECT 1 FROM device_tags t WHERE t.org_id = p_org AND t.device_id = p_device)
        OR EXISTS (SELECT 1 FROM device_names n WHERE n.org_id = p_org AND n.device_id = p_device AND n.source = 'user')
        -- Merged with another one, or split off from it.
        OR EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = p_org AND m.device_id = p_device AND m.by_hand)
        -- One that's in the settings, whether or not anybody reads it. Before it has answered for the first time, that
        -- only shows by its address.
        OR EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = p_org AND i.device_id = p_device)
        OR EXISTS (SELECT 1 FROM bindings b JOIN infrastructure_devices i ON i.org_id = b.org_id AND i.address_space_id = b.address_space_id AND i.address = b.ip
            WHERE b.org_id = p_org AND b.device_id = p_device AND b.closed_at IS NULL AND i.device_id IS NULL)
        OR EXISTS (
            SELECT 1 FROM (SELECT p_device AS id UNION ALL SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = p_org AND a.new_device_id = p_device) x
            WHERE EXISTS (SELECT 1 FROM device_type_choices c WHERE c.org_id = p_org AND c.device_id = x.id)
                OR EXISTS (SELECT 1 FROM device_fact_choices c WHERE c.org_id = p_org AND c.device_id = x.id)
                -- Scanned differently from others, or not at all.
                OR EXISTS (SELECT 1 FROM enrichment_settings e WHERE e.org_id = p_org AND e.device_id = x.id)
                -- Somebody has said that a port is really its own.
                OR EXISTS (SELECT 1 FROM own_ports o WHERE o.org_id = p_org AND o.device_id = x.id)
                -- Somebody has decided about pictures of its screen or its camera.
                OR EXISTS (SELECT 1 FROM picture_choices p WHERE p.org_id = p_org AND p.device_id = x.id)
                OR EXISTS (SELECT 1 FROM vuln_suppressions v WHERE v.org_id = p_org AND v.device_id = x.id AND v.ended_at IS NULL))
$$;

-- A device's rows go with it when it's deleted. See the README.
-- +goose StatementBegin
DO $do$ BEGIN
    IF to_regclass('public.device_stores') IS NOT NULL THEN
        INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
            ('camera_looks', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
            ('picture_choices', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
            ('screen_looks', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$) ON CONFLICT DO NOTHING;
    END IF;
END $do$;
-- +goose StatementEnd

-- +goose Down
ALTER TABLE enrichment_jobs DROP COLUMN screen_grant, DROP COLUMN camera_grant,
    DROP COLUMN screen_ports, DROP COLUMN camera_ports;
DROP INDEX picture_jobs;
ALTER TABLE active_services DROP COLUMN picture_issued_at;
CREATE OR REPLACE FUNCTION is_kept(p_org text, p_device text) RETURNS boolean
LANGUAGE sql STABLE
AS $$
    SELECT EXISTS (SELECT 1 FROM devices d WHERE d.org_id = p_org AND d.device_id = p_device AND (d.known OR d.notes <> '' OR d.kind = 'infrastructure'))
        OR EXISTS (SELECT 1 FROM device_tags t WHERE t.org_id = p_org AND t.device_id = p_device)
        OR EXISTS (SELECT 1 FROM device_names n WHERE n.org_id = p_org AND n.device_id = p_device AND n.source = 'user')
        -- Merged with another one, or split off from it.
        OR EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = p_org AND m.device_id = p_device AND m.by_hand)
        -- One that's in the settings, whether or not anybody reads it. Before it has answered for the first time, that
        -- only shows by its address.
        OR EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = p_org AND i.device_id = p_device)
        OR EXISTS (SELECT 1 FROM bindings b JOIN infrastructure_devices i ON i.org_id = b.org_id AND i.address_space_id = b.address_space_id AND i.address = b.ip
            WHERE b.org_id = p_org AND b.device_id = p_device AND b.closed_at IS NULL AND i.device_id IS NULL)
        OR EXISTS (
            SELECT 1 FROM (SELECT p_device AS id UNION ALL SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = p_org AND a.new_device_id = p_device) x
            WHERE EXISTS (SELECT 1 FROM device_type_choices c WHERE c.org_id = p_org AND c.device_id = x.id)
                OR EXISTS (SELECT 1 FROM device_fact_choices c WHERE c.org_id = p_org AND c.device_id = x.id)
                -- Scanned differently from others, or not at all.
                OR EXISTS (SELECT 1 FROM enrichment_settings e WHERE e.org_id = p_org AND e.device_id = x.id)
                -- Somebody has said that a port is really its own.
                OR EXISTS (SELECT 1 FROM own_ports o WHERE o.org_id = p_org AND o.device_id = x.id)
                OR EXISTS (SELECT 1 FROM vuln_suppressions v WHERE v.org_id = p_org AND v.device_id = x.id AND v.ended_at IS NULL))
$$;
DROP TABLE camera_looks;
DROP TABLE screen_looks;
DROP TABLE picture_settings;
DROP TABLE picture_choices;
