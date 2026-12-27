-- What a web server has for each of the names that lead to it. A reverse proxy has a site for each, behind one address and port.

-- +goose Up
CREATE TABLE web_sites (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL,
    name             text        NOT NULL CHECK (name <> ''),
    port             integer     NOT NULL CHECK (port BETWEEN 1 AND 65535), -- over TCP, the one that was asked last
    device_id        text        NOT NULL,
    generation       bigint      NOT NULL, -- as in active_services
    secure           boolean     NOT NULL,
    status           integer     NOT NULL, -- 0: a job had the name, but nobody could tell what it gets. Then it's gone, too.
    title            text        NOT NULL,
    leads_to         text        NOT NULL,
    cert_not_after   timestamptz,
    cert_for_another boolean     NOT NULL,
    -- It only gets what everybody gets who asks for the address. So it's a name, but no site.
    like_address     boolean     NOT NULL,
    first_seen       timestamptz NOT NULL,
    last_seen        timestamptz NOT NULL,
    asked_at         timestamptz NOT NULL, -- whatever came of it
    -- What the last scan got instead, and which job that was from. It counts once the next one gets the same.
    other            text        CHECK (other IN ('nothing', 'site', 'address')),
    other_job_id     text,
    other_at         timestamptz,
    -- When it was first asked in vain, if it's gone.
    gone_at          timestamptz,
    PRIMARY KEY (org_id, address_space_id, ip, name),
    FOREIGN KEY (org_id, device_id) REFERENCES devices ON DELETE CASCADE,
    CHECK ((other IS NULL) = (other_job_id IS NULL) AND (other IS NULL) = (other_at IS NULL))
);
CREATE INDEX web_sites_device ON web_sites (org_id, device_id);
CREATE INDEX web_sites_name ON web_sites (org_id, name) WHERE gone_at IS NULL AND NOT like_address;
CREATE INDEX web_sites_last_seen ON web_sites (last_seen);
GRANT SELECT, INSERT, UPDATE, DELETE ON web_sites TO panoptes_app;
INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
    ('web_sites', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$);

-- +goose Down
DELETE FROM device_stores WHERE table_name = 'web_sites';
DROP TABLE web_sites;
