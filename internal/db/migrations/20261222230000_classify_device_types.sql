-- +goose Up

-- What kind of device each one is. internal/classify/devices writes all of this and says how it
-- works, except for the announcements, which ingest passes to it.

-- What each hardware address said about itself, in packets that it sent itself. passive_services and
-- dhcp_clients can't be used for this: they also have what others say about a device, and nobody
-- may make another device look like something that it isn't.
CREATE TABLE device_announcements (
    org_id           text        NOT NULL,
    mac              macaddr     NOT NULL,
    address_space_id text        NOT NULL,
    kind             text        NOT NULL CHECK (kind IN ('dhcp', 'mdns', 'upnp', 'netbios')),
    -- The mDNS instance or the USN. '' for the kinds that a device only has one of.
    name             text        NOT NULL,
    -- Only what the rules look at.
    said             jsonb       NOT NULL,
    -- It isn't written each time, so it can be a day behind.
    heard_at         timestamptz NOT NULL,
    PRIMARY KEY (org_id, mac, address_space_id, kind, name),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces ON DELETE CASCADE
);

-- What the rules say. device_types_now has what counts.
CREATE TABLE device_types (
    org_id        text        NOT NULL,
    device_id     text        NOT NULL,
    type          text        NOT NULL, -- '': unknown
    confidence    real        NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    rule          text        NOT NULL, -- the one that said the most for it
    -- Every rule that fitted, and why: [{"rule": "…", "type": "…", "strength": 0.85, "because": ["…"]}]
    reasons       jsonb       NOT NULL,
    rules_version integer     NOT NULL,
    decided_at    timestamptz NOT NULL, -- when it last changed
    -- The type that people were last told about, theirs included.
    told          text        NOT NULL DEFAULT '',
    PRIMARY KEY (org_id, device_id),
    FOREIGN KEY (org_id, device_id) REFERENCES devices
);
CREATE INDEX device_types_version ON device_types (rules_version);

-- What users say, over what the rules say. The device is the one that it was at the time:
-- device_aliases leads to the one that it's part of now.
CREATE TABLE device_type_choices (
    org_id    text        NOT NULL,
    device_id text        NOT NULL,
    type      text        NOT NULL CHECK (type <> ''),
    chosen_by text        NOT NULL,
    chosen_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, device_id),
    FOREIGN KEY (org_id, device_id) REFERENCES devices,
    FOREIGN KEY (org_id, chosen_by) REFERENCES users (org_id, user_id)
);

-- The type of each device that has one. If several that were merged had a choice, its own counts,
-- and then the newest.
CREATE VIEW device_types_now WITH (security_invoker = true) AS
SELECT d.org_id, d.device_id, coalesce(c.type, t.type) AS type, c.type IS NOT NULL AS chosen, c.chosen_by, c.chosen_at,
    coalesce(t.type, '') AS worked_out, coalesce(t.confidence, 0) AS confidence, coalesce(t.rule, '') AS rule, coalesce(t.reasons, '[]') AS reasons
FROM devices d
LEFT JOIN device_types t ON t.org_id = d.org_id AND t.device_id = d.device_id
LEFT JOIN LATERAL (
    SELECT x.type, x.chosen_by, x.chosen_at FROM device_type_choices x
    WHERE x.org_id = d.org_id AND (x.device_id = d.device_id
        OR x.device_id IN (SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = d.org_id AND a.new_device_id = d.device_id))
    ORDER BY x.device_id = d.device_id DESC, x.chosen_at DESC, x.device_id LIMIT 1) c ON true
WHERE coalesce(c.type, t.type, '') <> '';

-- Devices to look at again.
CREATE SEQUENCE classify_queue_stamp;
CREATE TABLE classify_queue (
    org_id    text    NOT NULL,
    device_id text    NOT NULL,
    -- Many devices are in here for one reason, such as new rules. That's no news about each of them.
    baseline  boolean NOT NULL,
    -- Another one each time. Whoever is done with a device takes the row away only if it's still
    -- the one that they started from.
    stamp     bigint  NOT NULL DEFAULT nextval('classify_queue_stamp'),
    PRIMARY KEY (org_id, device_id)
);
CREATE INDEX classify_queue_order ON classify_queue (stamp);

-- Whoever changes something that the rules look at needn't know about them. The rows are locked in
-- one order, so that two transactions can't wait for each other.
-- +goose StatementBegin
CREATE FUNCTION classify_again(p_org text, p_devices text[]) RETURNS void
LANGUAGE sql
AS $$
    INSERT INTO classify_queue (org_id, device_id, baseline)
        SELECT DISTINCT p_org, i.id, false FROM unnest(p_devices) AS i (id) WHERE i.id IS NOT NULL ORDER BY 2
    ON CONFLICT (org_id, device_id) DO UPDATE SET baseline = classify_queue.baseline AND EXCLUDED.baseline, stamp = EXCLUDED.stamp
$$;

CREATE FUNCTION classify_mac_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.device_id = OLD.device_id AND NEW.vendor = OLD.vendor THEN
        RETURN NULL;
    END IF;
    PERFORM classify_again(coalesce(NEW.org_id, OLD.org_id), ARRAY[NEW.device_id, OLD.device_id]);
    RETURN NULL;
END
$$;

CREATE FUNCTION classify_announced() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.said = OLD.said THEN
        RETURN NULL;
    END IF;
    PERFORM classify_again(NEW.org_id, ARRAY(SELECT m.device_id FROM device_macs m
        WHERE m.org_id = NEW.org_id AND m.mac = NEW.mac AND m.address_space_id IN ('', NEW.address_space_id)));
    RETURN NULL;
END
$$;

CREATE FUNCTION classify_service_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.service = OLD.service AND NEW.device_id = OLD.device_id AND NEW.generation = OLD.generation THEN
        RETURN NULL;
    END IF;
    PERFORM classify_again(coalesce(NEW.org_id, OLD.org_id), ARRAY[NEW.device_id, OLD.device_id]);
    RETURN NULL;
END
$$;

CREATE FUNCTION classify_name_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF coalesce(NEW.source, OLD.source) <> 'user' OR TG_OP = 'UPDATE' AND NEW.name = OLD.name THEN
        RETURN NULL;
    END IF;
    PERFORM classify_again(coalesce(NEW.org_id, OLD.org_id), ARRAY[NEW.device_id, OLD.device_id]);
    RETURN NULL;
END
$$;

CREATE FUNCTION classify_device_merged() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM classify_again(NEW.org_id, ARRAY[NEW.new_device_id]);
    RETURN NULL;
END
$$;

CREATE FUNCTION classify_choice_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM classify_again(coalesce(NEW.org_id, OLD.org_id), ARRAY[(SELECT coalesce(max(a.new_device_id), coalesce(NEW.device_id, OLD.device_id))
        FROM device_aliases a WHERE a.org_id = coalesce(NEW.org_id, OLD.org_id) AND a.old_device_id = coalesce(NEW.device_id, OLD.device_id))]);
    RETURN NULL;
END
$$;

CREATE FUNCTION classify_polled() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND (NEW.description, NEW.object_id, NEW.system_name, NEW.forwarding_at IS NULL)
            IS NOT DISTINCT FROM (OLD.description, OLD.object_id, OLD.system_name, OLD.forwarding_at IS NULL) THEN
        RETURN NULL;
    END IF;
    PERFORM classify_again(NEW.org_id, ARRAY(SELECT i.device_id FROM infrastructure_devices i
        WHERE i.org_id = NEW.org_id AND i.infrastructure_device_id = NEW.infrastructure_device_id));
    RETURN NULL;
END
$$;

CREATE FUNCTION classify_neighbor_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.mac IS NULL OR TG_OP = 'UPDATE' AND (NEW.mac, NEW.capabilities, NEW.description, NEW.system_name)
            IS NOT DISTINCT FROM (OLD.mac, OLD.capabilities, OLD.description, OLD.system_name) THEN
        RETURN NULL;
    END IF;
    PERFORM classify_again(NEW.org_id, ARRAY(SELECT m.device_id FROM device_macs m WHERE m.org_id = NEW.org_id AND m.mac = NEW.mac));
    RETURN NULL;
END
$$;

CREATE FUNCTION classify_moved() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND (NEW.infrastructure_device_id, NEW.port) = (OLD.infrastructure_device_id, OLD.port)
            OR NOT EXISTS (SELECT 1 FROM infrastructure_neighbors n WHERE n.org_id = NEW.org_id AND n.mac = NEW.mac) THEN
        RETURN NULL;
    END IF;
    PERFORM classify_again(NEW.org_id, ARRAY(SELECT m.device_id FROM device_macs m WHERE m.org_id = NEW.org_id AND m.mac = NEW.mac));
    RETURN NULL;
END
$$;
-- +goose StatementEnd

CREATE INDEX infrastructure_neighbors_mac ON infrastructure_neighbors (org_id, mac) WHERE mac IS NOT NULL;

CREATE TRIGGER classify_mac_changed AFTER INSERT OR UPDATE OR DELETE ON device_macs FOR EACH ROW EXECUTE FUNCTION classify_mac_changed();
CREATE TRIGGER classify_announced AFTER INSERT OR UPDATE ON device_announcements FOR EACH ROW EXECUTE FUNCTION classify_announced();
CREATE TRIGGER classify_service_changed AFTER INSERT OR UPDATE OR DELETE ON active_services FOR EACH ROW EXECUTE FUNCTION classify_service_changed();
CREATE TRIGGER classify_name_changed AFTER INSERT OR UPDATE OR DELETE ON device_names FOR EACH ROW EXECUTE FUNCTION classify_name_changed();
CREATE TRIGGER classify_device_merged AFTER INSERT OR UPDATE OF new_device_id ON device_aliases FOR EACH ROW EXECUTE FUNCTION classify_device_merged();
CREATE TRIGGER classify_choice_changed AFTER INSERT OR UPDATE OR DELETE ON device_type_choices FOR EACH ROW EXECUTE FUNCTION classify_choice_changed();
CREATE TRIGGER classify_polled AFTER INSERT OR UPDATE ON infrastructure_state FOR EACH ROW EXECUTE FUNCTION classify_polled();
CREATE TRIGGER classify_neighbor_changed AFTER INSERT OR UPDATE ON infrastructure_neighbors FOR EACH ROW EXECUTE FUNCTION classify_neighbor_changed();
CREATE TRIGGER classify_moved AFTER INSERT OR UPDATE ON locations FOR EACH ROW EXECUTE FUNCTION classify_moved();

-- What was found before there was any of this.
INSERT INTO classify_queue (org_id, device_id, baseline) SELECT org_id, device_id, true FROM devices WHERE status IN ('active', 'stale');

GRANT SELECT, INSERT, UPDATE, DELETE ON device_announcements, device_types, device_type_choices, classify_queue TO panoptes_app;
GRANT SELECT ON device_types_now TO panoptes_app;
GRANT USAGE ON SEQUENCE classify_queue_stamp TO panoptes_app;
-- The triggers call it with the rights of whoever changes something, and nobody else needs it.
REVOKE EXECUTE ON FUNCTION classify_again FROM PUBLIC;
GRANT EXECUTE ON FUNCTION classify_again TO panoptes_app;

-- +goose Down
DROP TRIGGER classify_moved ON locations;
DROP TRIGGER classify_neighbor_changed ON infrastructure_neighbors;
DROP TRIGGER classify_polled ON infrastructure_state;
DROP TRIGGER classify_device_merged ON device_aliases;
DROP TRIGGER classify_name_changed ON device_names;
DROP TRIGGER classify_service_changed ON active_services;
DROP TRIGGER classify_mac_changed ON device_macs;
DROP INDEX infrastructure_neighbors_mac;
DROP VIEW device_types_now;
DROP TABLE classify_queue;
DROP SEQUENCE classify_queue_stamp;
DROP TABLE device_type_choices;
DROP TABLE device_types;
DROP TABLE device_announcements;
DROP FUNCTION classify_moved();
DROP FUNCTION classify_neighbor_changed();
DROP FUNCTION classify_polled();
DROP FUNCTION classify_choice_changed();
DROP FUNCTION classify_device_merged();
DROP FUNCTION classify_name_changed();
DROP FUNCTION classify_service_changed();
DROP FUNCTION classify_announced();
DROP FUNCTION classify_mac_changed();
DROP FUNCTION classify_again(text, text[]);
