-- Starts from: function:classify_computers_changed 416127208b25
-- Starts from: function:classify_directory_switched e1df488ed776
-- +goose Up
-- What a directory says about a computer counts for the device on which it has signed in to the network with its own account: see bySignIn in
-- internal/classify/devices. So that device is looked at again as well, whenever the directory has something else about the computer. Package
-- whose sees to it after a sign-in.
-- When a computer last proved who it is. What came later that day without a proof doesn't take that away.
ALTER TABLE signin_days ADD COLUMN proven_at timestamptz;
ALTER TABLE signin_seen ADD COLUMN proven_at timestamptz;
UPDATE signin_days SET proven_at = last_at WHERE kind = 'computer' AND upper(authentication) IN ('EAP', 'PEAP');
UPDATE signin_seen s SET proven_at = d.at FROM (SELECT org_id, server_id, mac, identity_key, max(proven_at) AS at FROM signin_days WHERE proven_at IS NOT NULL GROUP BY 1, 2, 3, 4) d
    WHERE (s.org_id, s.server_id, s.mac, s.kind, s.identity_key) = (d.org_id, d.server_id, d.mac, 'computer', d.identity_key);
CREATE INDEX directory_computers_sid ON directory_computers (org_id, object_sid) WHERE object_sid <> '';
-- +goose StatementBegin
-- All devices that some sign-ins of computers are about: those with these MAC addresses, and all others with one of these accounts or with that of
-- a computer that was at one of the addresses. On how many devices an account is counts for each of them, and so does whether one is a dock.
CREATE FUNCTION same_computers(p_org text, p_macs macaddr[], p_accounts text[]) RETURNS SETOF text
LANGUAGE sql STABLE
AS $$
    -- Each of these goes by an index, one address or account at a time, whether or not there are statistics. The kind isn't asked for together with
    -- an address: there's an index that begins with it, and Postgres would go through all computers for each address.
    WITH accounts AS MATERIALIZED (
        SELECT unnest(p_accounts) AS id
        UNION SELECT s.identity_key FROM unnest(p_macs) x (mac)
            CROSS JOIN LATERAL (SELECT kind, identity_key FROM public.signin_seen WHERE org_id = p_org AND mac = x.mac OFFSET 0) s WHERE s.kind = 'computer'),
    macs AS MATERIALIZED (
        SELECT unnest(p_macs) AS mac
        UNION SELECT s.mac FROM accounts a
            CROSS JOIN LATERAL (SELECT mac FROM public.signin_seen WHERE org_id = p_org AND kind = 'computer' AND identity_key = a.id OFFSET 0) s WHERE a.id <> '')
    SELECT DISTINCT m.device_id FROM macs x CROSS JOIN LATERAL (SELECT device_id FROM public.device_macs WHERE org_id = p_org AND mac = x.mac OFFSET 0) m
$$;
CREATE OR REPLACE FUNCTION classify_computers_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    orgs    text[];
    objects text[];
    sids    text[];
    v_org   text;
BEGIN
    IF TG_OP = 'INSERT' THEN
        SELECT array_agg(n.org_id), array_agg(n.object_id), array_agg(n.object_sid) INTO orgs, objects, sids FROM new_rows n;
    ELSIF TG_OP = 'DELETE' THEN
        SELECT array_agg(o.org_id), array_agg(o.object_id), array_agg(o.object_sid) INTO orgs, objects, sids FROM old_rows o;
    ELSE
        SELECT array_agg(n.org_id), array_agg(n.object_id), array_agg(n.object_sid) || array_agg(o.object_sid) INTO orgs, objects, sids FROM new_rows n JOIN old_rows o USING (org_id, source_id, object_id)
            WHERE (o.os, o.os_version, o.dns_host_name, o.disabled, o.gone_at, o.object_sid) IS DISTINCT FROM (n.os, n.os_version, n.dns_host_name, n.disabled, n.gone_at, n.object_sid);
    END IF;
    FOR v_org IN SELECT DISTINCT c.org_id FROM unnest(orgs) AS c (org_id) ORDER BY 1 LOOP
        PERFORM public.classify_again(v_org, ARRAY(SELECT m.device_id FROM unnest(orgs, objects) AS c (org_id, object_id)
            JOIN public.directory_computer_places p ON p.org_id = c.org_id AND p.object_id = c.object_id AND p.ended_at IS NULL
            JOIN public.device_macs m ON m.org_id = p.org_id AND m.mac = p.mac WHERE c.org_id = v_org
            UNION SELECT m.device_id FROM unnest(CASE WHEN TG_OP = 'UPDATE' THEN orgs || orgs ELSE orgs END, sids) AS c (org_id, sid)
            CROSS JOIN LATERAL (SELECT org_id, mac FROM public.signin_seen WHERE org_id = c.org_id AND kind = 'computer' AND identity_key = c.sid OFFSET 0) s
            JOIN public.device_macs m ON m.org_id = s.org_id AND m.mac = s.mac WHERE c.org_id = v_org AND c.sid <> ''));
    END LOOP;
    RETURN NULL;
END
$$;
CREATE OR REPLACE FUNCTION classify_directory_switched() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM public.classify_again(NEW.org_id, ARRAY(SELECT m.device_id FROM public.directory_computers c
        JOIN public.directory_computer_places p ON p.org_id = c.org_id AND p.object_id = c.object_id AND p.ended_at IS NULL
        JOIN public.device_macs m ON m.org_id = p.org_id AND m.mac = p.mac WHERE c.org_id = NEW.org_id AND c.source_id = NEW.source_id
        UNION SELECT m.device_id FROM public.directory_computers c
        CROSS JOIN LATERAL (SELECT org_id, mac FROM public.signin_seen WHERE org_id = c.org_id AND kind = 'computer' AND identity_key = c.object_sid OFFSET 0) s
        JOIN public.device_macs m ON m.org_id = s.org_id AND m.mac = s.mac WHERE c.org_id = NEW.org_id AND c.source_id = NEW.source_id AND c.object_sid <> ''));
    RETURN NULL;
END
$$;
-- With its server, a sign-in goes too, and then nothing proves any more which computer it was.
CREATE FUNCTION classify_sign_ins_removed() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    v_org text;
BEGIN
    FOR v_org IN SELECT DISTINCT o.org_id FROM old_rows o WHERE o.kind = 'computer' ORDER BY 1 LOOP
        PERFORM public.classify_again(v_org, ARRAY(SELECT public.same_computers(v_org, x.macs, x.accounts)
            FROM (SELECT array_agg(o.mac) AS macs, array_agg(o.identity_key) AS accounts FROM old_rows o WHERE o.org_id = v_org AND o.kind = 'computer') x));
    END LOOP;
    RETURN NULL;
END
$$;
-- A MAC address says who made a device, and which computers have signed in on it. The device that has it, the one that had it, and all others of
-- those computers go into the queue at once. One after the other, two transactions could wait for each other, whatever order each of them has.
CREATE FUNCTION classify_macs_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    orgs    text[];
    macs    macaddr[];
    devices text[];
    others  boolean[]; -- whether another device has it now, or none
    v_org   text;
BEGIN
    IF TG_OP = 'INSERT' THEN
        SELECT array_agg(n.org_id), array_agg(n.mac), array_agg(n.device_id), array_agg(true) INTO orgs, macs, devices, others FROM new_rows n;
    ELSIF TG_OP = 'DELETE' THEN
        SELECT array_agg(o.org_id), array_agg(o.mac), array_agg(o.device_id), array_agg(true) INTO orgs, macs, devices, others FROM old_rows o;
    ELSE
        -- Mostly it's only been seen again.
        SELECT array_agg(org_id), array_agg(mac), array_agg(x.id), array_agg(x.other) INTO orgs, macs, devices, others
            FROM new_rows n FULL JOIN old_rows o USING (org_id, mac, address_space_id)
                CROSS JOIN LATERAL (VALUES (n.device_id, n.device_id IS DISTINCT FROM o.device_id), (o.device_id, n.device_id IS DISTINCT FROM o.device_id)) x (id, other)
            WHERE x.id IS NOT NULL AND (n.device_id, n.vendor) IS DISTINCT FROM (o.device_id, o.vendor);
    END IF;
    FOR v_org IN SELECT DISTINCT c.org_id FROM unnest(orgs) AS c (org_id) ORDER BY 1 LOOP
        PERFORM public.classify_again(v_org, ARRAY(SELECT c.id FROM unnest(orgs, devices) AS c (org_id, id) WHERE c.org_id = v_org
            UNION SELECT public.same_computers(v_org, ARRAY(SELECT c.mac FROM unnest(orgs, macs, others) AS c (org_id, mac, other) WHERE c.org_id = v_org AND c.other), '{}')));
    END LOOP;
    RETURN NULL;
END
$$;
-- +goose StatementEnd
-- The version before never calls this function by itself: only its trigger did, and those below do the same for it.
DROP TRIGGER classify_mac_changed ON device_macs;
DROP FUNCTION classify_mac_changed();
CREATE TRIGGER classify_macs_added AFTER INSERT ON device_macs REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION classify_macs_changed();
CREATE TRIGGER classify_macs_changed AFTER UPDATE ON device_macs REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION classify_macs_changed();
CREATE TRIGGER classify_macs_removed AFTER DELETE ON device_macs REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION classify_macs_changed();
GRANT EXECUTE ON FUNCTION same_computers(text, macaddr[], text[]) TO panoptes_app;
CREATE TRIGGER classify_computers_added AFTER INSERT ON directory_computers REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION classify_computers_changed();
CREATE TRIGGER classify_sign_ins_removed AFTER DELETE ON signin_seen REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION classify_sign_ins_removed();

-- +goose Down
DROP TRIGGER classify_sign_ins_removed ON signin_seen;
DROP TRIGGER classify_computers_added ON directory_computers;
DROP FUNCTION classify_sign_ins_removed();
DROP TRIGGER classify_macs_removed ON device_macs;
DROP TRIGGER classify_macs_changed ON device_macs;
DROP TRIGGER classify_macs_added ON device_macs;
DROP FUNCTION classify_macs_changed();
DROP FUNCTION same_computers(text, macaddr[], text[]);
-- +goose StatementBegin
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
-- +goose StatementEnd
CREATE TRIGGER classify_mac_changed AFTER INSERT OR UPDATE OR DELETE ON device_macs FOR EACH ROW EXECUTE FUNCTION classify_mac_changed();
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION classify_computers_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    orgs    text[];
    objects text[];
    v_org   text;
BEGIN
    IF TG_OP = 'DELETE' THEN
        SELECT array_agg(o.org_id), array_agg(o.object_id) INTO orgs, objects FROM old_rows o;
    ELSE
        SELECT array_agg(n.org_id), array_agg(n.object_id) INTO orgs, objects FROM new_rows n JOIN old_rows o USING (org_id, source_id, object_id)
            WHERE (o.os, o.os_version, o.dns_host_name, o.disabled, o.gone_at) IS DISTINCT FROM (n.os, n.os_version, n.dns_host_name, n.disabled, n.gone_at);
    END IF;
    FOR v_org IN SELECT DISTINCT c.org_id FROM unnest(orgs) AS c (org_id) ORDER BY 1 LOOP
        PERFORM public.classify_again(v_org, ARRAY(SELECT m.device_id FROM unnest(orgs, objects) AS c (org_id, object_id)
            JOIN public.directory_computer_places p ON p.org_id = c.org_id AND p.object_id = c.object_id AND p.ended_at IS NULL
            JOIN public.device_macs m ON m.org_id = p.org_id AND m.mac = p.mac WHERE c.org_id = v_org));
    END LOOP;
    RETURN NULL;
END
$$;
CREATE OR REPLACE FUNCTION classify_directory_switched() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM public.classify_again(NEW.org_id, ARRAY(SELECT m.device_id FROM public.directory_computers c
        JOIN public.directory_computer_places p ON p.org_id = c.org_id AND p.object_id = c.object_id AND p.ended_at IS NULL
        JOIN public.device_macs m ON m.org_id = p.org_id AND m.mac = p.mac WHERE c.org_id = NEW.org_id AND c.source_id = NEW.source_id));
    RETURN NULL;
END
$$;
-- +goose StatementEnd
DROP INDEX directory_computers_sid;
ALTER TABLE signin_seen DROP COLUMN proven_at;
ALTER TABLE signin_days DROP COLUMN proven_at;
