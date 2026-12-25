-- +goose Up

-- Charge for a message by its stream sequence, not its contents. Keying by a hash of the body let an
-- eye resend one 1 MiB message endlessly, each copy with a new sequence but the same hash, every one
-- free while the charge was remembered. The sequence is only so that a redelivery by the bus, after
-- ingest stopped between admitting and acknowledging, isn't charged twice; a message the eye sends
-- again has a new sequence and is charged again. received_ns stays, to tidy by age.
DELETE FROM eye_charges a USING eye_charges b
    WHERE a.org_id = b.org_id AND a.eye_id = b.eye_id AND a.seq = b.seq AND a.ctid < b.ctid;
ALTER TABLE eye_charges DROP CONSTRAINT eye_charges_pkey, DROP COLUMN message, ADD PRIMARY KEY (org_id, eye_id, seq);

-- +goose Down
-- The rows live only for moments, so clearing them to restore the previous key (org_id, eye_id,
-- message), which that migration's code relies on, loses nothing.
DELETE FROM eye_charges;
ALTER TABLE eye_charges DROP CONSTRAINT eye_charges_pkey, ADD COLUMN message bigint NOT NULL, ADD PRIMARY KEY (org_id, eye_id, message);
