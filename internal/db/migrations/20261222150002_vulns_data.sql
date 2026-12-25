-- +goose Up

-- What's known about vulnerabilities, and which devices have them. internal/vulns writes all of
-- this, except for the queue, which others add to by changing services.
--
-- The first tables are copies of public data, the same for everybody. They have no organization,
-- because a public CVE belongs to nobody. An organization's rows can refer to them, and never the
-- other way around.

-- Where the data comes from, and how new it is.
CREATE TABLE vuln_sources (
    source     text        PRIMARY KEY CHECK (source IN ('nvd', 'kev', 'epss')),
    -- The version that the source gives its data, if it has one.
    version    text        NOT NULL DEFAULT '',
    -- Everything that the source had by then is in here. NULL: there's nothing yet.
    as_of      timestamptz,
    records    bigint      NOT NULL DEFAULT 0,
    applied_at timestamptz,
    -- The last time that somebody asked the source, and what went wrong, if anything did.
    tried_at   timestamptz,
    error      text        NOT NULL DEFAULT ''
);
INSERT INTO vuln_sources (source) VALUES ('nvd'), ('kev'), ('epss');

-- The last bundle that was imported, for installations without internet access.
CREATE TABLE vuln_bundle (
    single      boolean     PRIMARY KEY DEFAULT true CHECK (single),
    sequence    bigint      NOT NULL,
    signed_by   text        NOT NULL, -- the public key
    imported_at timestamptz NOT NULL
);

CREATE TABLE vuln_cves (
    cve_id         text        PRIMARY KEY CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,19}$'),
    published_at   timestamptz NOT NULL,
    modified_at    timestamptz NOT NULL,
    status         text        NOT NULL, -- the NVD's word for it, such as Analyzed
    description    text        NOT NULL,
    -- From the newest version of CVSS that the CVE has a score for. NULL: it has none.
    cvss_version   text,
    cvss           real        CHECK (cvss BETWEEN 0 AND 10),
    cvss_vector    text,
    severity       text        NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'unknown')),
    cwes           text[]      NOT NULL,
    links          text[]      NOT NULL, -- http and https only
    -- Which software has it, as the NVD writes it, without what nobody needs. Empty: the NVD
    -- hasn't said yet, or the CVE was rejected.
    configurations jsonb       NOT NULL,
    -- Changes with everything that decides who has it, and with nothing else.
    match_hash     bytea       NOT NULL
);

-- The products that a CVE is about, to find those that matter for a service.
CREATE TABLE vuln_cve_products (
    vendor  text NOT NULL,
    product text NOT NULL,
    cve_id  text NOT NULL REFERENCES vuln_cves ON DELETE CASCADE,
    PRIMARY KEY (vendor, product, cve_id)
);
CREATE INDEX vuln_cve_products_cve ON vuln_cve_products (cve_id);

-- What CISA knows to be exploited. It can be ahead of the NVD, so there's no reference.
CREATE TABLE vuln_kev (
    cve_id     text    PRIMARY KEY,
    name       text    NOT NULL,
    added_on   date    NOT NULL,
    due_on     date,
    action     text    NOT NULL,
    ransomware boolean NOT NULL -- used by ransomware, as far as CISA knows
);

-- How likely each CVE is to be exploited. A score is only written when it has moved enough to
-- matter, so it can be a little older than the source.
CREATE TABLE vuln_epss (
    cve_id     text PRIMARY KEY,
    score      real NOT NULL CHECK (score BETWEEN 0 AND 1),
    percentile real NOT NULL CHECK (percentile BETWEEN 0 AND 1)
);

-- A load of the NVD that isn't complete yet. It takes many requests, so it can go on where it
-- stopped, and nothing of it counts before the end.
CREATE TABLE vuln_nvd_load (
    single       boolean     PRIMARY KEY DEFAULT true CHECK (single),
    -- Which changes it's about. No start: every CVE there is.
    changed_from timestamptz,
    changed_to   timestamptz NOT NULL,
    next_index   integer     NOT NULL DEFAULT 0,
    -- How many the NVD said there are. NULL: it hasn't been asked yet.
    total        integer
);
CREATE TABLE vuln_nvd_incoming (LIKE vuln_cves INCLUDING ALL);
ALTER TABLE vuln_nvd_incoming ADD COLUMN vendors text[] NOT NULL, ADD COLUMN products text[] NOT NULL;

-- From here on, it's about somebody's devices.

-- Which vulnerabilities each service has, as far as its version tells.
CREATE TABLE vuln_matches (
    org_id           text        NOT NULL,
    address_space_id text        NOT NULL,
    ip               inet        NOT NULL,
    transport        text        NOT NULL,
    port             integer     NOT NULL,
    cve_id           text        NOT NULL REFERENCES vuln_cves,
    -- likely: the version has it. possible: something about the version isn't known, and
    -- caveats says what.
    confidence       text        NOT NULL CHECK (confidence IN ('likely', 'possible')),
    caveats          text[]      NOT NULL,
    -- Whether it runs on what it has to for this to matter. '': on anything.
    platform         text        NOT NULL CHECK (platform IN ('', 'confirmed', 'unconfirmed')),
    -- Why: the name of the software, what it fits, and what the service said.
    cpe              text        NOT NULL,
    criterion        jsonb       NOT NULL,
    evidence         text        NOT NULL,
    first_matched_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, address_space_id, ip, transport, port, cve_id),
    FOREIGN KEY (org_id, address_space_id, ip, transport, port) REFERENCES active_services ON DELETE CASCADE,
    CHECK ((confidence = 'likely') = (caveats = '{}'))
);
CREATE INDEX vuln_matches_cve ON vuln_matches (cve_id);

-- What people have been told about, so that nobody hears of the same thing twice. A row stays
-- when the service goes away, because it may only have a new address.
CREATE TABLE vuln_device_cves (
    org_id        text        NOT NULL,
    device_id     text        NOT NULL,
    cve_id        text        NOT NULL,
    first_seen    timestamptz NOT NULL,
    told_new      boolean     NOT NULL DEFAULT false,
    told_kev      boolean     NOT NULL DEFAULT false,
    -- Its score is above the alarm threshold, and hasn't fallen well below it since.
    epss_high     boolean     NOT NULL DEFAULT false,
    PRIMARY KEY (org_id, device_id, cve_id),
    FOREIGN KEY (org_id, device_id) REFERENCES devices
);

-- The software that each device has, under every name that the NVD could use for it. It finds the
-- devices that a changed CVE is about.
CREATE TABLE vuln_device_products (
    org_id    text NOT NULL,
    device_id text NOT NULL,
    vendor    text NOT NULL,
    product   text NOT NULL,
    PRIMARY KEY (org_id, device_id, vendor, product),
    FOREIGN KEY (org_id, device_id) REFERENCES devices
);
CREATE INDEX vuln_device_products_product ON vuln_device_products (vendor, product);

-- What somebody has decided about a vulnerability of a device.
CREATE TABLE vuln_suppressions (
    org_id         text        NOT NULL,
    suppression_id text        NOT NULL CHECK (suppression_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    -- As it was when somebody decided. device_aliases leads to the one that it's part of now.
    device_id      text        NOT NULL,
    cve_id         text        NOT NULL,
    port           integer     CHECK (port BETWEEN 1 AND 65535), -- NULL: every port
    reason         text        NOT NULL CHECK (reason IN ('accepted', 'false_positive')),
    note           text        NOT NULL DEFAULT '',
    created_by     text        NOT NULL,
    created_at     timestamptz NOT NULL,
    expires_at     timestamptz CHECK (expires_at > created_at), -- NULL: never
    -- When it stopped counting: it expired, or somebody took it back.
    ended_at       timestamptz,
    PRIMARY KEY (org_id, suppression_id),
    FOREIGN KEY (org_id, device_id) REFERENCES devices,
    FOREIGN KEY (org_id, created_by) REFERENCES users (org_id, user_id)
);
CREATE UNIQUE INDEX vuln_suppressions_one ON vuln_suppressions (org_id, device_id, cve_id, coalesce(port, 0)) WHERE ended_at IS NULL;
CREATE INDEX vuln_suppressions_expiry ON vuln_suppressions (expires_at) WHERE ended_at IS NULL AND expires_at IS NOT NULL;

-- Devices to look at again.
CREATE SEQUENCE vuln_queue_stamp;
CREATE TABLE vuln_queue (
    org_id    text        NOT NULL,
    device_id text        NOT NULL,
    -- Whether its services have to be compared with the CVEs again. Otherwise something else that
    -- shows has changed, such as a score.
    rematch   boolean     NOT NULL,
    -- Many devices are in here for one reason, such as the first load. Whatever comes out of it
    -- goes into a digest.
    baseline  boolean     NOT NULL,
    -- Another one each time. Whoever is done with a device takes the row away only if it's still
    -- the one that they started from.
    stamp     bigint      NOT NULL DEFAULT nextval('vuln_queue_stamp'),
    PRIMARY KEY (org_id, device_id)
);
CREATE INDEX vuln_queue_order ON vuln_queue (stamp);

-- Whoever changes a service needn't know about vulnerabilities.
-- +goose StatementBegin
CREATE FUNCTION vuln_service_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.cpes = OLD.cpes AND NEW.os = OLD.os AND NEW.device_id = OLD.device_id AND NEW.generation = OLD.generation THEN
        RETURN NULL;
    END IF;
    IF TG_OP <> 'INSERT' THEN
        INSERT INTO vuln_queue (org_id, device_id, rematch, baseline) VALUES (OLD.org_id, OLD.device_id, true, false)
        ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, stamp = EXCLUDED.stamp;
    END IF;
    IF TG_OP = 'INSERT' OR TG_OP = 'UPDATE' AND NEW.device_id <> OLD.device_id THEN
        INSERT INTO vuln_queue (org_id, device_id, rematch, baseline) VALUES (NEW.org_id, NEW.device_id, true, false)
        ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, stamp = EXCLUDED.stamp;
    END IF;
    RETURN NULL;
END
$$;

CREATE FUNCTION vuln_device_merged() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    INSERT INTO vuln_queue (org_id, device_id, rematch, baseline) VALUES (NEW.org_id, NEW.new_device_id, true, false)
    ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, stamp = EXCLUDED.stamp;
    RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER vuln_service_changed AFTER INSERT OR UPDATE OR DELETE ON active_services
    FOR EACH ROW EXECUTE FUNCTION vuln_service_changed();
CREATE TRIGGER vuln_device_merged AFTER INSERT OR UPDATE OF new_device_id ON device_aliases
    FOR EACH ROW EXECUTE FUNCTION vuln_device_merged();

-- What was found before there was any of this.
INSERT INTO vuln_queue (org_id, device_id, rematch, baseline)
    SELECT DISTINCT org_id, device_id, true, true FROM active_services;

-- Only the role vulndata writes public data. It has the application's privileges too.
GRANT SELECT ON vuln_sources, vuln_bundle, vuln_cves, vuln_cve_products, vuln_kev, vuln_epss, vuln_nvd_load, vuln_nvd_incoming TO panoptes_app;
GRANT UPDATE ON vuln_sources TO panoptes_vulndata;
GRANT INSERT, UPDATE, DELETE ON vuln_bundle, vuln_cves, vuln_cve_products, vuln_kev, vuln_epss, vuln_nvd_load, vuln_nvd_incoming TO panoptes_vulndata;
GRANT SELECT, INSERT, UPDATE, DELETE ON vuln_matches, vuln_device_cves, vuln_device_products, vuln_queue TO panoptes_app;
GRANT SELECT, INSERT, UPDATE (ended_at) ON vuln_suppressions TO panoptes_app;
GRANT USAGE ON SEQUENCE vuln_queue_stamp TO panoptes_app;

-- +goose Down
DROP TRIGGER vuln_device_merged ON device_aliases;
DROP TRIGGER vuln_service_changed ON active_services;
DROP FUNCTION vuln_device_merged();
DROP FUNCTION vuln_service_changed();
DROP TABLE vuln_queue;
DROP SEQUENCE vuln_queue_stamp;
DROP TABLE vuln_suppressions;
DROP TABLE vuln_device_products;
DROP TABLE vuln_device_cves;
DROP TABLE vuln_matches;
DROP TABLE vuln_nvd_incoming;
DROP TABLE vuln_nvd_load;
DROP TABLE vuln_epss;
DROP TABLE vuln_kev;
DROP TABLE vuln_cve_products;
DROP TABLE vuln_cves;
DROP TABLE vuln_bundle;
DROP TABLE vuln_sources;
