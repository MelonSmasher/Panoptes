-- Whole-block scanning state: per-device/block coverage, harm/cooldown/manual-round state,
-- worker harm events for 3-in-an-hour range stops, per-range override for controller ranges,
-- and job/run markers for two-phase and block-only jobs.

-- +goose Up
SET LOCAL lock_timeout = '3s';

CREATE TABLE block_coverage (
    org_id text NOT NULL REFERENCES organizations(org_id) ON DELETE CASCADE,
    device_id text NOT NULL,
    address_space_id text NOT NULL,
    block_number smallint NOT NULL CHECK (block_number >= 0 AND block_number < 7),
    covered_to integer NOT NULL DEFAULT 0 CHECK (covered_to >= 0 AND covered_to <= 65535),
    covered_at timestamptz,
    ip inet,
    unchecked boolean NOT NULL DEFAULT false,
    PRIMARY KEY (org_id, device_id, address_space_id, block_number),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces(org_id, address_space_id) ON DELETE CASCADE
);

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE block_coverage TO panoptes_app;

CREATE TABLE device_block_state (
    org_id text NOT NULL REFERENCES organizations(org_id) ON DELETE CASCADE,
    device_id text NOT NULL,
    address_space_id text NOT NULL,
    harm_count integer NOT NULL DEFAULT 0,
    quarter_pace boolean NOT NULL DEFAULT false,
    paused_until timestamptz,
    blocked_off boolean NOT NULL DEFAULT false,
    blocked_reason text NOT NULL DEFAULT '',
    last_stopped_at timestamptz,
    last_block_at timestamptz,
    round_ended_at timestamptz,
    first_round_done boolean NOT NULL DEFAULT false,
    first_round_found integer NOT NULL DEFAULT 0,
    manual_next_block smallint CHECK (manual_next_block IS NULL OR (manual_next_block >= 0 AND manual_next_block < 7)),
    manual_started_at timestamptz,
    takes_everything_at timestamptz,
    PRIMARY KEY (org_id, device_id, address_space_id),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces(org_id, address_space_id) ON DELETE CASCADE
);

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE device_block_state TO panoptes_app;

CREATE TABLE block_harm_events (
    org_id text NOT NULL REFERENCES organizations(org_id) ON DELETE CASCADE,
    event_id text NOT NULL,
    address_space_id text NOT NULL,
    worker_id text NOT NULL,
    device_id text NOT NULL,
    range_cidr cidr,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, event_id),
    FOREIGN KEY (org_id, address_space_id) REFERENCES address_spaces(org_id, address_space_id) ON DELETE CASCADE
);

CREATE INDEX block_harm_events_recent_idx ON block_harm_events (org_id, worker_id, address_space_id, occurred_at);

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE block_harm_events TO panoptes_app;

-- +goose StatementBegin
DO $do$ BEGIN
    IF to_regclass('public.device_stores') IS NOT NULL THEN
        INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
            ('block_coverage', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
            ('device_block_state', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$),
            ('block_harm_events', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$)
        ON CONFLICT DO NOTHING;
    END IF;
END $do$;
-- +goose StatementEnd

ALTER TABLE ranges
    ADD COLUMN whole_blocks_override boolean NOT NULL DEFAULT false;

ALTER TABLE enrichment_jobs
    ADD COLUMN has_block boolean NOT NULL DEFAULT false,
    ADD COLUMN block_only boolean NOT NULL DEFAULT false,
    ADD COLUMN phase1_done boolean NOT NULL DEFAULT false;

ALTER TABLE enrichment_runs
    ADD COLUMN is_block boolean NOT NULL DEFAULT false,
    ADD COLUMN block_covered_to integer NOT NULL DEFAULT 0,
    ADD COLUMN block_takes_everything boolean NOT NULL DEFAULT false,
    ADD COLUMN block_unchecked boolean NOT NULL DEFAULT false,
    ADD COLUMN block_stopped boolean NOT NULL DEFAULT false;

-- +goose Down
SET LOCAL lock_timeout = '3s';

-- +goose StatementBegin
DO $do$ BEGIN
    IF to_regclass('public.device_stores') IS NOT NULL THEN
        DELETE FROM device_stores WHERE table_name IN ('block_coverage', 'device_block_state', 'block_harm_events');
    END IF;
END $do$;
-- +goose StatementEnd
ALTER TABLE enrichment_runs
    DROP COLUMN block_stopped,
    DROP COLUMN block_unchecked,
    DROP COLUMN block_takes_everything,
    DROP COLUMN block_covered_to,
    DROP COLUMN is_block;
ALTER TABLE enrichment_jobs DROP COLUMN phase1_done, DROP COLUMN block_only, DROP COLUMN has_block;
ALTER TABLE ranges DROP COLUMN whole_blocks_override;
DROP TABLE block_harm_events;
DROP TABLE device_block_state;
DROP TABLE block_coverage;
