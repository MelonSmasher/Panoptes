-- +goose Up

-- Who announces themselves over LLDP or CDP where an eye listens. Ingest writes it, and the
-- columns mean what they do in infrastructure_neighbors, which has what polled switches hear. All
-- of it is text that other machines sent: it's never to be trusted as markup.
CREATE TABLE eye_neighbors (
    org_id       text        NOT NULL,
    eye_id       text        NOT NULL,
    interface    text        NOT NULL,
    protocol     text        NOT NULL CHECK (protocol IN ('lldp', 'cdp')),
    neighbor     text        NOT NULL,
    remote_port  text        NOT NULL,
    mac          macaddr,
    system_name  text        NOT NULL DEFAULT '',
    description  text        NOT NULL DEFAULT '',
    capabilities text[]      NOT NULL DEFAULT '{}',
    addresses    inet[]      NOT NULL DEFAULT '{}',
    first_seen   timestamptz NOT NULL,
    last_seen    timestamptz NOT NULL,
    PRIMARY KEY (org_id, eye_id, interface, protocol, neighbor, remote_port),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes,
    CHECK (last_seen >= first_seen)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON eye_neighbors TO panoptes_app;

-- +goose Down
DROP TABLE eye_neighbors;
