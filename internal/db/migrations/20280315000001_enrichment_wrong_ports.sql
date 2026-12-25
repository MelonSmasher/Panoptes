-- Ports where a question already got an answer from something else, so the next scan tries another candidate port
-- the next day, and stops asking for a month once none is left.

-- +goose Up
ALTER TABLE questions_asked
    ADD COLUMN wrong_ports integer[] NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE questions_asked DROP COLUMN wrong_ports;
