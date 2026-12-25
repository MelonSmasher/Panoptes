-- +goose Up

-- What's known about each device besides its type: who made it, which model it is, its firmware and its operating
-- system. internal/classify/devices writes it, together with device_types, which says what version of the rules it's by.
CREATE TABLE device_facts (
    org_id           text    NOT NULL,
    device_id        text    NOT NULL,
    fact             text    NOT NULL CHECK (fact IN ('maker', 'model', 'firmware', 'os')),
    -- For os it's a key, such as unifi: see classify.Systems. It's empty if there are several.
    value            text    NOT NULL,
    -- The units of a stack aren't all the same: these are what they are.
    several          text[]  NOT NULL DEFAULT '{}',
    confidence       real    NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    -- People should hear that it isn't certain.
    probably         boolean NOT NULL,
    -- For os, its version: 12 for debian. A device's firmware is a fact of its own.
    version          text    NOT NULL DEFAULT '',
    -- The system that this one is built on, as a key, and its version: linux and 3.6.5.
    built_on         text    NOT NULL DEFAULT '',
    built_on_version text    NOT NULL DEFAULT '',
    -- What it came from, so that people can be shown when that was last read: snmp or units.
    clue             text    NOT NULL,
    rule             text    NOT NULL, -- the one that said the most for it, or '' if it took none
    -- Everything that speaks for it, and for others: [{"rule": "…", "says": "…", "strength": 0.95, "because": ["…"]}]
    reasons          jsonb   NOT NULL,
    PRIMARY KEY (org_id, device_id, fact),
    FOREIGN KEY (org_id, device_id) REFERENCES devices,
    CHECK ((value = '') = (cardinality(several) > 0))
);
GRANT SELECT, INSERT, UPDATE, DELETE ON device_facts TO panoptes_app;

-- What a device is made of says which model it is.
-- +goose StatementBegin
CREATE FUNCTION classify_units_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND (NEW.class, NEW.model, NEW.software_version) = (OLD.class, OLD.model, OLD.software_version) THEN
        RETURN NULL;
    END IF;
    PERFORM classify_again(coalesce(NEW.org_id, OLD.org_id), ARRAY(SELECT i.device_id FROM infrastructure_devices i
        WHERE i.org_id = coalesce(NEW.org_id, OLD.org_id) AND i.infrastructure_device_id = coalesce(NEW.infrastructure_device_id, OLD.infrastructure_device_id)));
    RETURN NULL;
END
$$;

-- Whoever puts something right that was never true sets panoptes.correction to on for the transaction. What a device
-- turns out to be because of that is no news. One that was waiting with news keeps it.
CREATE OR REPLACE FUNCTION classify_again(p_org text, p_devices text[]) RETURNS void
LANGUAGE sql
AS $$
    INSERT INTO classify_queue (org_id, device_id, baseline)
        SELECT DISTINCT p_org, i.id, coalesce(current_setting('panoptes.correction', true), '') = 'on' FROM unnest(p_devices) AS i (id) WHERE i.id IS NOT NULL ORDER BY 2
    ON CONFLICT (org_id, device_id) DO UPDATE SET baseline = classify_queue.baseline AND EXCLUDED.baseline, stamp = EXCLUDED.stamp
$$;
-- +goose StatementEnd
CREATE TRIGGER classify_units_changed AFTER INSERT OR UPDATE OR DELETE ON infrastructure_units FOR EACH ROW EXECUTE FUNCTION classify_units_changed();

-- +goose Down
DROP TRIGGER classify_units_changed ON infrastructure_units;
DROP FUNCTION classify_units_changed();
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION classify_again(p_org text, p_devices text[]) RETURNS void
LANGUAGE sql
AS $$
    INSERT INTO classify_queue (org_id, device_id, baseline)
        SELECT DISTINCT p_org, i.id, false FROM unnest(p_devices) AS i (id) WHERE i.id IS NOT NULL ORDER BY 2
    ON CONFLICT (org_id, device_id) DO UPDATE SET baseline = classify_queue.baseline AND EXCLUDED.baseline, stamp = EXCLUDED.stamp
$$;
-- +goose StatementEnd
DROP TABLE device_facts;
