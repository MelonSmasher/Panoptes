-- What a silent port was asked on top of the usual, and when for the last time. It isn't asked the same again for a month.

-- +goose Up
CREATE TABLE port_questions (
    org_id    text        NOT NULL,
    device_id text        NOT NULL,
    port      integer     NOT NULL CHECK (port BETWEEN 1 AND 65535), -- over TCP
    question  text        NOT NULL, -- its name in panoptes.enrich.v1.Question, such as QUESTION_REDIS
    asked_at  timestamptz NOT NULL,
    PRIMARY KEY (org_id, device_id, port, question),
    FOREIGN KEY (org_id, device_id) REFERENCES devices ON DELETE CASCADE
);
GRANT SELECT, INSERT, UPDATE, DELETE ON port_questions TO panoptes_app;

-- A device's rows go with it when it's deleted. See the README.
-- +goose StatementBegin
DO $do$ BEGIN
    IF to_regclass('public.device_stores') IS NOT NULL THEN
        INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
            ('port_questions', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$) ON CONFLICT DO NOTHING;
    END IF;
END $do$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE port_questions;
