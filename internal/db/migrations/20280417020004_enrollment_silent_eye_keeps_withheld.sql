-- Remember when ARP coverage ended only because its eye went silent (rather than an
-- administrator's password-confirmed change), and remember at a switch's login that it was
-- withheld for a contested address, so a silent eye can never free a withheld login on its own.

-- +goose Up
SET LOCAL lock_timeout = '3s';

ALTER TABLE arp_coverage
    ADD COLUMN ended_silent boolean NOT NULL DEFAULT false;

ALTER TABLE infrastructure_snmp
    ADD COLUMN contest_held_at timestamptz;
GRANT UPDATE (contest_held_at) ON infrastructure_snmp TO panoptes_app;

CREATE INDEX arp_sweeps_cidr ON arp_sweeps USING gist (cidr inet_ops);
CREATE INDEX arp_coverage_silent_cidr ON arp_coverage USING gist (cidr inet_ops) WHERE ended_silent;

-- +goose Down
SET LOCAL lock_timeout = '3s';

DROP INDEX IF EXISTS arp_coverage_silent_cidr;
DROP INDEX IF EXISTS arp_sweeps_cidr;

ALTER TABLE infrastructure_snmp
    DROP COLUMN contest_held_at;

ALTER TABLE arp_coverage
    DROP COLUMN ended_silent;
