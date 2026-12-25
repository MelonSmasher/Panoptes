-- +goose Up

-- Charge for a message by what's in it, not by when the bus received it, so that the same message
-- delivered again, with a new sequence after the duplicates window, isn't charged twice. A resend
-- after a lost acknowledgement has the same bytes. received_ns stays, for tidying by age.
DELETE FROM eye_charges a USING eye_charges b
    WHERE a.org_id = b.org_id AND a.eye_id = b.eye_id AND a.message = b.message AND a.received_ns > b.received_ns;
ALTER TABLE eye_charges DROP CONSTRAINT eye_charges_pkey, ADD PRIMARY KEY (org_id, eye_id, message);

-- +goose Down
ALTER TABLE eye_charges DROP CONSTRAINT eye_charges_pkey, ADD PRIMARY KEY (org_id, eye_id, received_ns, message);
