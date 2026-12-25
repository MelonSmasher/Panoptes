-- +goose Up

-- What each eye should run: every version of its desired config. The newest one is what
-- the eye-config bucket holds. Old versions stay, because an eye that was offline sends
-- snapshots made under them. The application can add versions but never change one.
CREATE TABLE eye_configs (
    org_id     text        NOT NULL,
    eye_id     text        NOT NULL,
    version    bigint      NOT NULL CHECK (version > 0),
    -- The message exactly as published. Secrets in it are sealed to the eye's curve key.
    payload    bytea       NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, eye_id, version),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
);

-- The latest heartbeat of each eye, including the config it has applied. The version has
-- no foreign key: the eye reports it, and what it says isn't ours to refuse.
CREATE TABLE eye_heartbeats (
    org_id                 text        NOT NULL,
    eye_id                 text        NOT NULL,
    received_at            timestamptz NOT NULL,
    eye_clock              timestamptz NOT NULL, -- the eye's own time when it sent this
    applied_config_version bigint,               -- NULL: none yet
    -- The host's nftables guard, from its status file. Unless it's ok, the eye collects
    -- nothing.
    guard_state            text        NOT NULL CHECK (guard_state IN ('ok', 'missing', 'stale', 'failed')),
    guard_checked_at       timestamptz,
    guard_rules_hash       text,
    PRIMARY KEY (org_id, eye_id),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
) WITH (fillfactor = 70); -- every heartbeat updates a row in place

-- The latest status of each collector on each eye, such as "SNMP auth failed" for one
-- switch, or "interface missing" for one range.
CREATE TABLE eye_collector_status (
    org_id      text        NOT NULL,
    eye_id      text        NOT NULL,
    collector   text        NOT NULL CHECK (collector <> ''), -- the method, such as arp_sweep
    target      text        NOT NULL DEFAULT '',              -- '': the collector as a whole
    state       text        NOT NULL CHECK (state IN ('ok', 'warning', 'error', 'disabled')),
    message     text        NOT NULL DEFAULT '',
    since       timestamptz NOT NULL, -- when it entered this state
    reported_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, eye_id, collector, target),
    FOREIGN KEY (org_id, eye_id) REFERENCES eyes
) WITH (fillfactor = 70);

GRANT SELECT, INSERT ON eye_configs TO panoptes_app;
GRANT SELECT, INSERT, UPDATE ON eye_heartbeats TO panoptes_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON eye_collector_status TO panoptes_app;

-- +goose Down
DROP TABLE eye_collector_status;
DROP TABLE eye_heartbeats;
DROP TABLE eye_configs;
