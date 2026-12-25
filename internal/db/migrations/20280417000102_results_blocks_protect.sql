-- What protects devices from whole-block scans, and makes their coverage true: which address a block was for, what
-- was silent only because of a block, when a device was last scanned completely, and a manual round that doesn't take
-- the place of ordinary scans. Nothing writes any of it while organizations.whole_blocks is off.

-- +goose Up
SET LOCAL lock_timeout = '3s';

ALTER TABLE enrichment_runs
    -- The address that a block was for. Its last part names no target.
    ADD COLUMN block_ip inet,
    -- The port of a machine or a printer that ended it, or 0.
    ADD COLUMN block_ended_by integer NOT NULL DEFAULT 0,
    -- How far it got without any answer. That counts once an eye has seen the device afterwards.
    ADD COLUMN block_tried_to integer NOT NULL DEFAULT 0,
    -- The address was somebody else's by the time one of its parts came.
    ADD COLUMN block_lost boolean NOT NULL DEFAULT false,
    -- An ordinary scan was silent after a block had stopped, and nothing had answered in between. That's no sleep.
    ADD COLUMN after_stop boolean NOT NULL DEFAULT false;

ALTER TABLE enrichment_jobs
    ADD COLUMN block_done boolean NOT NULL DEFAULT false;

ALTER TABLE block_coverage
    -- When the block was begun at its first port, and when it was last covered to its end.
    ADD COLUMN began_at timestamptz,
    ADD COLUMN full_at timestamptz,
    -- All addresses that it was covered at. It only counts for a device that had them then.
    ADD COLUMN ips inet[] NOT NULL DEFAULT '{}',
    ADD COLUMN waiting_from integer NOT NULL DEFAULT 0,
    ADD COLUMN waiting_to integer NOT NULL DEFAULT 0,
    ADD COLUMN waiting_at timestamptz,
    ADD COLUMN waiting_ip inet;

ALTER TABLE device_block_state
    ADD COLUMN scanned_at timestamptz,
    ADD COLUMN last_harm_at timestamptz,
    -- Nothing has answered an ordinary scan since a block stopped, or since one that did harm.
    ADD COLUMN unanswered boolean NOT NULL DEFAULT false,
    ADD COLUMN harm_unanswered boolean NOT NULL DEFAULT false,
    -- A manual round: what was covered since then is left out, when its next block is due, and how often in a row one got nowhere.
    ADD COLUMN round_since timestamptz,
    ADD COLUMN round_at timestamptz,
    ADD COLUMN round_tries integer NOT NULL DEFAULT 0,
    -- When the ordinary scan is due that a block keeps waiting.
    ADD COLUMN ordinary_due_at timestamptz;

CREATE INDEX device_block_state_rounds ON device_block_state (org_id, round_at) WHERE manual_next_block IS NOT NULL;

ALTER TABLE block_harm_events
    ADD COLUMN ip inet;

-- +goose Down
SET LOCAL lock_timeout = '3s';
ALTER TABLE block_harm_events DROP COLUMN ip;
DROP INDEX device_block_state_rounds;
ALTER TABLE device_block_state
    DROP COLUMN ordinary_due_at, DROP COLUMN round_tries, DROP COLUMN round_at, DROP COLUMN round_since,
    DROP COLUMN harm_unanswered, DROP COLUMN unanswered, DROP COLUMN last_harm_at, DROP COLUMN scanned_at;
ALTER TABLE block_coverage
    DROP COLUMN waiting_ip, DROP COLUMN waiting_at, DROP COLUMN waiting_to, DROP COLUMN waiting_from,
    DROP COLUMN ips, DROP COLUMN full_at, DROP COLUMN began_at;
ALTER TABLE enrichment_jobs DROP COLUMN block_done;
ALTER TABLE enrichment_runs
    DROP COLUMN after_stop, DROP COLUMN block_lost, DROP COLUMN block_tried_to, DROP COLUMN block_ended_by, DROP COLUMN block_ip;
