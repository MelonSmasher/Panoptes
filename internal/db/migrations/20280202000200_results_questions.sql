-- What a device was asked besides the usual, and when for the last time. Once it has wanted a login for a question, it's
-- never asked that again: some systems count that as somebody who tries to get in, and lock the address out.

-- +goose Up
CREATE TABLE questions_asked (
    org_id    text        NOT NULL,
    device_id text        NOT NULL,
    question  text        NOT NULL, -- the ID of a rule under questions in internal/enrich/about/rules.yaml
    asked_at  timestamptz NOT NULL,
    login_at  timestamptz, -- when it wanted a login for the first time
    PRIMARY KEY (org_id, device_id, question),
    FOREIGN KEY (org_id, device_id) REFERENCES devices ON DELETE CASCADE
);
GRANT SELECT, INSERT, UPDATE, DELETE ON questions_asked TO panoptes_app;

-- +goose Down
DROP TABLE questions_asked;
