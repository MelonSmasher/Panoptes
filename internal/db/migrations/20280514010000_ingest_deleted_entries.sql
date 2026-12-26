-- +goose Up

-- What routers still had in their caches when its device was deleted. Many never forget an entry, and it would make the device again at
-- the next reading, with an alert, though nobody has seen it. So it doesn't count until the router reaches the host, or lists it anew.
-- The MAC address is only there as a hash with a key, as in deleted_macs. Nobody can read this table directly: the functions below
-- answer only for entries a router reports now.
CREATE TABLE deleted_entries (
    org_id                   text        NOT NULL,
    entry_id                 bigint      GENERATED ALWAYS AS IDENTITY,
    infrastructure_device_id text        NOT NULL,
    context                  text        NOT NULL,
    address_space_id         text        NOT NULL,
    ip                       inet        NOT NULL,
    hash                     bytea       NOT NULL,
    deleted_at               timestamptz NOT NULL,
    -- From when on such an entry counts again. NULL: it's still the old one. It's kept for a while after that, because an earlier reading
    -- can arrive later.
    until                    timestamptz,
    PRIMARY KEY (org_id, entry_id),
    UNIQUE (org_id, infrastructure_device_id, context, address_space_id, ip, hash),
    FOREIGN KEY (org_id, infrastructure_device_id) REFERENCES infrastructure_devices ON DELETE CASCADE
);

-- Whoever deletes a device writes that down first, while everything about it is still there.
-- +goose StatementBegin
CREATE FUNCTION note_deleted_entries() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    INSERT INTO public.deletion_keys (org_id, key) VALUES (NEW.org_id, uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid())) ON CONFLICT DO NOTHING;
    INSERT INTO public.deleted_entries (org_id, infrastructure_device_id, context, address_space_id, ip, hash, deleted_at)
        SELECT DISTINCT l.org_id, l.infrastructure_device_id, l.context, l.address_space_id, l.ip, public.deletion_hash(k.key, l.mac), NEW.deleted_at
        FROM public.device_macs m JOIN public.deletion_keys k ON k.org_id = m.org_id
            JOIN public.router_listings l ON l.org_id = m.org_id AND l.mac = m.mac AND l.end_at IS NULL
                AND (m.address_space_id = l.address_space_id OR m.address_space_id = ''
                    AND NOT EXISTS (SELECT 1 FROM public.device_macs o WHERE o.org_id = m.org_id AND o.mac = m.mac AND o.address_space_id = l.address_space_id))
        WHERE m.org_id = NEW.org_id AND m.device_id = NEW.device_id
        ON CONFLICT (org_id, infrastructure_device_id, context, address_space_id, ip, hash) DO UPDATE SET deleted_at = EXCLUDED.deleted_at, until = NULL;
    RETURN NULL;
END
$$;
CREATE TRIGGER deleted_entries AFTER INSERT OR UPDATE OF deleted_at ON deleted_devices FOR EACH ROW EXECUTE FUNCTION note_deleted_entries();

-- Whether this router's cache has any entry from a deleted device to check against.
CREATE FUNCTION has_deleted_entries(p_org text, p_router text, p_context text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT EXISTS (SELECT 1 FROM public.deleted_entries WHERE org_id = p_org AND infrastructure_device_id = p_router AND context = p_context)
$$;

-- Which entries of a router's cache are such ones, by their place in the lists, and whether a device has the MAC address again.
CREATE FUNCTION deleted_entries_among(p_org text, p_router text, p_context text, p_spaces text[], p_ips inet[], p_macs macaddr[])
RETURNS TABLE (place bigint, entry_id bigint, until timestamptz, known boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT x.place, d.entry_id, d.until, EXISTS (SELECT 1 FROM public.device_macs m WHERE m.org_id = p_org AND m.mac = x.mac AND m.address_space_id IN ('', x.space))
    FROM public.deletion_keys k CROSS JOIN unnest(p_spaces, p_ips, p_macs) WITH ORDINALITY x (space, ip, mac, place)
        JOIN public.deleted_entries d ON d.org_id = p_org AND d.infrastructure_device_id = p_router AND d.context = p_context
            AND d.address_space_id = x.space AND d.ip = x.ip AND d.hash = public.deletion_hash(k.key, x.mac)
    WHERE k.org_id = p_org
$$;

-- Notes that a router has reached, re-seen or forgotten entries of deleted devices from p_at on.
CREATE FUNCTION release_deleted_entries(p_org text, p_router text, p_context text, p_at timestamptz, p_back bigint[], p_listed bigint[], p_deleted_before timestamptz) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE public.deleted_entries SET until = p_at
    WHERE org_id = p_org AND infrastructure_device_id = p_router AND context = p_context AND until IS NULL
        AND (entry_id = ANY (p_back) OR entry_id <> ALL (p_listed) AND deleted_at < p_deleted_before)
$$;

-- Removes entries whose retention window after the router forgot or reached them has passed.
CREATE FUNCTION tidy_deleted_entries(p_org text, p_before timestamptz) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    DELETE FROM public.deleted_entries WHERE org_id = p_org AND until < p_before
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION note_deleted_entries, has_deleted_entries, deleted_entries_among, release_deleted_entries, tidy_deleted_entries FROM PUBLIC;
GRANT EXECUTE ON FUNCTION has_deleted_entries, deleted_entries_among, release_deleted_entries, tidy_deleted_entries TO panoptes_app;

-- +goose Down
DROP TRIGGER deleted_entries ON deleted_devices;
DROP FUNCTION tidy_deleted_entries, release_deleted_entries, deleted_entries_among, has_deleted_entries, note_deleted_entries;
DROP TABLE deleted_entries;
