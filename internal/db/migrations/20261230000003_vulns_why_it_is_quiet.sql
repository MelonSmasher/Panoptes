-- +goose Up

-- The device is in here because Panoptes compares versions by other rules now. baseline is for new data. What
-- comes of either goes into a digest, which says which of them it was.
ALTER TABLE vuln_queue ADD COLUMN renewed boolean NOT NULL DEFAULT false;

-- If attackers use a vulnerability, a match is likely even if nobody has named a version that repairs it. The
-- caveat stays, because that's what people have to know.
ALTER TABLE vuln_matches DROP CONSTRAINT vuln_matches_check;
ALTER TABLE vuln_matches ADD CONSTRAINT vuln_matches_check
    CHECK (CASE confidence WHEN 'likely' THEN caveats <@ '{every_version,unrepaired}' ELSE caveats <> '{}' END);

-- +goose Down
UPDATE vuln_matches SET confidence = 'possible' WHERE confidence = 'likely' AND caveats <> '{}';
ALTER TABLE vuln_matches DROP CONSTRAINT vuln_matches_check;
ALTER TABLE vuln_matches ADD CONSTRAINT vuln_matches_check CHECK ((confidence = 'likely') = (caveats = '{}'));
UPDATE vuln_queue SET baseline = true WHERE renewed;
ALTER TABLE vuln_queue DROP COLUMN renewed;
