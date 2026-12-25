-- +goose Up

-- A CIDR that one eye scans. Two eyes that cover the same network have a row each,
-- because the interface and the way there are the eye's own.
CREATE TABLE ranges (
    org_id           text        NOT NULL,
    range_id         text        NOT NULL,
    -- Devices found here belong to this site, whichever eye saw them: an address space can
    -- span sites.
    site_id          text        NOT NULL,
    address_space_id text        NOT NULL,
    eye_id           text        NOT NULL,
    -- attached: on one of the eye host's interfaces, swept with ARP.
    -- routed: reached through the host's routing table, swept with IP probes.
    kind             text        NOT NULL CHECK (kind IN ('attached', 'routed')),
    cidr             cidr        NOT NULL,
    interface        text,
    -- A known host in or before a routed range. A sweep only counts if it answers.
    anchor           inet,
    created_at       timestamptz NOT NULL DEFAULT now(),
    -- Set for routed ranges only, so that the foreign key below holds them to the eye's one
    -- routed address space.
    routed_address_space_id text GENERATED ALWAYS AS (CASE kind WHEN 'routed' THEN address_space_id END) STORED,
    PRIMARY KEY (org_id, range_id),
    UNIQUE (org_id, eye_id, address_space_id, cidr),
    FOREIGN KEY (org_id, site_id) REFERENCES sites,
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces,
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes,
    CONSTRAINT ranges_in_routed_address_space FOREIGN KEY (org_id, eye_id, routed_address_space_id)
        REFERENCES eyes (org_id, eye_id, routed_address_space_id),
    CONSTRAINT ranges_attached CHECK (kind <> 'attached'
        OR (interface IS NOT NULL AND interface <> '' AND anchor IS NULL)),
    -- IP sweeps are IPv4 only.
    CONSTRAINT ranges_routed CHECK (kind <> 'routed'
        OR (interface IS NULL AND family(cidr) = 4
            AND anchor IS NOT NULL AND family(anchor) = 4 AND masklen(anchor) = 32))
);

-- Addresses nobody may touch. Collection and enrichment check them before every action.
CREATE TABLE exclusions (
    org_id           text        NOT NULL REFERENCES organizations,
    exclusion_id     text        NOT NULL,
    address_space_id text, -- NULL: in every address space
    cidr             cidr        NOT NULL,
    reason           text        NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, exclusion_id),
    UNIQUE NULLS NOT DISTINCT (org_id, address_space_id, cidr),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces
);

GRANT SELECT, INSERT, DELETE,
    UPDATE (site_id, address_space_id, eye_id, kind, cidr, interface, anchor) ON ranges TO panoptes_app;
GRANT SELECT, INSERT, DELETE, UPDATE (address_space_id, cidr, reason) ON exclusions TO panoptes_app;

-- +goose Down
DROP TABLE exclusions;
DROP TABLE ranges;
