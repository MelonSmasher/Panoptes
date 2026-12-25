-- +goose Up

-- The open ports that are nothing special. Any other one that opens causes the event
-- service.uncommon. internal/results/commonports reads these, and has the list for an
-- organization without a row.
CREATE TABLE common_ports (
    org_id     text        PRIMARY KEY REFERENCES organizations,
    tcp        integer[]   NOT NULL,
    udp        integer[]   NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (0 < ALL (tcp) AND 65536 > ALL (tcp) AND 0 < ALL (udp) AND 65536 > ALL (udp)),
    CHECK (cardinality(tcp) <= 1000 AND cardinality(udp) <= 1000)
);
-- The same for sites with a list of their own, which takes the place of the other.
CREATE TABLE site_common_ports (
    org_id     text        NOT NULL,
    site_id    text        NOT NULL,
    tcp        integer[]   NOT NULL,
    udp        integer[]   NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, site_id),
    FOREIGN KEY (org_id, site_id) REFERENCES sites ON DELETE CASCADE,
    CHECK (0 < ALL (tcp) AND 65536 > ALL (tcp) AND 0 < ALL (udp) AND 65536 > ALL (udp)),
    CHECK (cardinality(tcp) <= 1000 AND cardinality(udp) <= 1000)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON common_ports, site_common_ports TO panoptes_app;

-- The end of the certificate that there's been a warning about. Another certificate has another
-- one, so it gets a warning of its own.
ALTER TABLE active_services ADD COLUMN cert_warned_for timestamptz;

-- +goose Down
ALTER TABLE active_services DROP COLUMN cert_warned_for;
DROP TABLE site_common_ports;
DROP TABLE common_ports;
