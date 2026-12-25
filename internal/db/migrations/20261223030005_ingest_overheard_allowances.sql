-- +goose Up

-- What an eye overhears has allowances of its own, because any host can make it hear a lot. That
-- mustn't cost the eye what it finds out by itself, or what it hears elsewhere.
-- pool: empty for all that the eye looks up, 'heard <interface>' for an interface that its ranges
-- are on, and 'heard' for all others together.
ALTER TABLE eye_allowances ADD COLUMN pool text NOT NULL DEFAULT '',
    DROP CONSTRAINT eye_allowances_pkey, ADD PRIMARY KEY (org_id, eye_id, pool);
ALTER TABLE eye_pauses ADD COLUMN pool text NOT NULL DEFAULT '',
    DROP CONSTRAINT eye_pauses_pkey, ADD PRIMARY KEY (org_id, eye_id, pool, paused_from);

-- Only what the eye overheard is missing. What it looked up in that time is all there.
ALTER TABLE collection_gaps ADD COLUMN overheard boolean NOT NULL DEFAULT false;

-- +goose Down
DELETE FROM collection_gaps WHERE overheard;
ALTER TABLE collection_gaps DROP COLUMN overheard;
DELETE FROM eye_pauses WHERE pool <> '';
ALTER TABLE eye_pauses DROP CONSTRAINT eye_pauses_pkey, ADD PRIMARY KEY (org_id, eye_id, paused_from), DROP COLUMN pool;
DELETE FROM eye_allowances WHERE pool <> '';
ALTER TABLE eye_allowances DROP CONSTRAINT eye_allowances_pkey, ADD PRIMARY KEY (org_id, eye_id), DROP COLUMN pool;
