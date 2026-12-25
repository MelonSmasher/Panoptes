-- +goose Up

-- Since when a rule has been in force that changes what the stored evidence means. What only turns out because of it
-- isn't news for the first hours.
CREATE TABLE rules_since (
    rule  text        PRIMARY KEY,
    since timestamptz NOT NULL DEFAULT now()
);
-- remembered: that a router still has a host in its cache is no sign that it's there, where an eye would find it.
INSERT INTO rules_since (rule) VALUES ('remembered');
GRANT SELECT ON rules_since TO panoptes_app;

-- +goose Down
DROP TABLE rules_since;
