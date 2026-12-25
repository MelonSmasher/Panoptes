-- +goose Up

-- What the Wi-Fi of a VLAN at a site is called, in the words of a person. Many networks have one name for each VLAN, and
-- a switch only knows the VLAN. A VLAN can have several, and then nobody can tell which one a device is on.
CREATE TABLE wifi_names (
    org_id     text        NOT NULL,
    site_id    text        NOT NULL,
    vlan       integer     NOT NULL CHECK (vlan BETWEEN 1 AND 4094),
    -- An SSID has up to 32 bytes.
    name       text        NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, site_id, vlan, name),
    FOREIGN KEY (org_id, site_id) REFERENCES sites ON DELETE CASCADE
);
GRANT SELECT, INSERT, DELETE ON wifi_names TO panoptes_app;

-- +goose Down
DROP TABLE wifi_names;
