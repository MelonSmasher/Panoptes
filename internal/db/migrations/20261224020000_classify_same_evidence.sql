-- +goose Up

-- What each device has said about itself. What a MAC said in an address space belongs to the device
-- that owns it there, which isn't always the one that owns it everywhere else. Whoever judges a device
-- by this, or by how old something is among it, goes by this view.
CREATE VIEW device_own_announcements WITH (security_invoker = true) AS
SELECT m.org_id, m.device_id, a.mac, a.address_space_id, a.kind, a.name, a.said, a.heard_at
FROM device_macs m
JOIN device_announcements a ON a.org_id = m.org_id AND a.mac = m.mac AND CASE m.address_space_id
    WHEN '' THEN NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = a.org_id AND o.mac = a.mac AND o.address_space_id = a.address_space_id)
    ELSE a.address_space_id = m.address_space_id END;
GRANT SELECT ON device_own_announcements TO panoptes_app;

-- An announcement counts for 30 days before the newest one of its device, like the constant recent in
-- internal/classify/devices. When one is heard again, that can change which ones count: it did not,
-- and does now, or it makes others too old.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION classify_announced() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    old_after CONSTANT interval := '30 days';
BEGIN
    PERFORM classify_again(NEW.org_id, ARRAY(
        SELECT d.device_id
        FROM (SELECT DISTINCT a.device_id FROM device_own_announcements a
            WHERE (a.org_id, a.mac, a.address_space_id, a.kind, a.name) = (NEW.org_id, NEW.mac, NEW.address_space_id, NEW.kind, NEW.name)) d
        CROSS JOIN LATERAL (SELECT greatest(OLD.heard_at, max(a.heard_at)) AS newest FROM device_own_announcements a
            WHERE a.org_id = NEW.org_id AND a.device_id = d.device_id
                AND (a.mac, a.address_space_id, a.kind, a.name) <> (NEW.mac, NEW.address_space_id, NEW.kind, NEW.name)) before
        WHERE TG_OP = 'INSERT' OR NEW.said <> OLD.said OR OLD.heard_at <= before.newest - old_after
            OR EXISTS (SELECT 1 FROM device_own_announcements a WHERE a.org_id = NEW.org_id AND a.device_id = d.device_id
                AND (a.mac, a.address_space_id, a.kind, a.name) <> (NEW.mac, NEW.address_space_id, NEW.kind, NEW.name)
                AND a.heard_at > before.newest - old_after AND a.heard_at <= greatest(before.newest, NEW.heard_at) - old_after)));
    RETURN NULL;
END
$$;

-- The same for neighbors. One that's there counts whenever it was heard, and one that's gone for 30
-- days before the device was last seen. What's told late can make that later.
CREATE OR REPLACE FUNCTION classify_neighbor_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND (NEW.mac, NEW.capabilities, NEW.description, NEW.system_name, NEW.current)
            IS NOT DISTINCT FROM (OLD.mac, OLD.capabilities, OLD.description, OLD.system_name, OLD.current)
            AND (NEW.current OR NEW.last_seen = OLD.last_seen) THEN
        RETURN NULL;
    END IF;
    -- One that's long gone is deleted. If the device has gone quiet as well, there's nothing newer to
    -- go by, and it stays what it was until it comes back.
    PERFORM classify_again(coalesce(NEW.org_id, OLD.org_id), ARRAY(SELECT m.device_id FROM device_macs m JOIN devices d USING (org_id, device_id)
        WHERE m.org_id = coalesce(NEW.org_id, OLD.org_id) AND m.mac IN (NEW.mac, OLD.mac) AND (TG_OP <> 'DELETE' OR OLD.current OR d.status = 'active')));
    RETURN NULL;
END
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION classify_neighbor_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND (NEW.mac, NEW.capabilities, NEW.description, NEW.system_name, NEW.current)
            IS NOT DISTINCT FROM (OLD.mac, OLD.capabilities, OLD.description, OLD.system_name, OLD.current) THEN
        RETURN NULL;
    END IF;
    PERFORM classify_again(coalesce(NEW.org_id, OLD.org_id), ARRAY(SELECT m.device_id FROM device_macs m JOIN devices d USING (org_id, device_id)
        WHERE m.org_id = coalesce(NEW.org_id, OLD.org_id) AND m.mac IN (NEW.mac, OLD.mac) AND (TG_OP <> 'DELETE' OR OLD.current OR d.status = 'active')));
    RETURN NULL;
END
$$;
CREATE OR REPLACE FUNCTION classify_announced() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.said = OLD.said AND NOT EXISTS (SELECT 1 FROM device_announcements o WHERE o.org_id = NEW.org_id AND o.mac = NEW.mac
            AND o.heard_at <= NEW.heard_at - interval '30 days' AND o.heard_at > OLD.heard_at - interval '30 days') THEN
        RETURN NULL;
    END IF;
    PERFORM classify_again(NEW.org_id, ARRAY(SELECT m.device_id FROM device_macs m
        WHERE m.org_id = NEW.org_id AND m.mac = NEW.mac AND m.address_space_id IN ('', NEW.address_space_id)));
    RETURN NULL;
END
$$;
-- +goose StatementEnd
DROP VIEW device_own_announcements;
