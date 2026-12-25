-- +goose Up

-- Blocks of locally administered MAC addresses that aren't made up by phones, but given out by something of
-- the organization's own: a cluster, a hypervisor, a router. Devices with such an address are treated like
-- any other. Those of QEMU, KVM, Docker and Microsoft's load balancing are built in.
CREATE TABLE mac_conventions (
    org_id     text        NOT NULL REFERENCES organizations,
    -- As identity.MACPrefix writes it: whole bytes, or a full address with a length in bits.
    prefix     text        NOT NULL CHECK (prefix ~ '^[0-9a-f]{2}(:[0-9a-f]{2}){1,5}(/[0-9]{1,2})?$'),
    note       text        NOT NULL DEFAULT '' CHECK (char_length(note) <= 500),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, prefix)
);
GRANT SELECT, INSERT, DELETE ON mac_conventions TO panoptes_app;

-- +goose Down
DROP TABLE mac_conventions;
