-- +goose Up

-- An address can be in several address spaces, and be another device in each. '' is for all of them,
-- which is what the entries from before this mean. referred is the same for the foreign key, which
-- can't have ''.
ALTER TABLE alert_rule_ignored
    ADD COLUMN address_space_id text NOT NULL DEFAULT '',
    ADD COLUMN referred text GENERATED ALWAYS AS (nullif(address_space_id, '')) STORED,
    ADD FOREIGN KEY (org_id, referred) REFERENCES address_spaces ON DELETE CASCADE,
    DROP CONSTRAINT alert_rule_ignored_pkey,
    ADD PRIMARY KEY (org_id, rule_id, ip, port, address_space_id);
CREATE INDEX alert_rule_ignored_space ON alert_rule_ignored (org_id, referred);

-- +goose Down
DELETE FROM alert_rule_ignored WHERE address_space_id <> '';
ALTER TABLE alert_rule_ignored
    DROP CONSTRAINT alert_rule_ignored_pkey,
    ADD PRIMARY KEY (org_id, rule_id, ip, port),
    DROP COLUMN referred,
    DROP COLUMN address_space_id;
