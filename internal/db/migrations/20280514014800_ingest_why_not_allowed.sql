-- +goose Up
-- "not allowed" was for three things that are put right in three places: no policy of the server fits, the account isn't permitted, or the
-- policy that fits doesn't allow it then or there. Only the last one is called that now. Nobody knows which it was in the rows from before.
ALTER TABLE signin_refusals DROP CONSTRAINT signin_refusals_reason_check;
ALTER TABLE signin_refusals ADD CONSTRAINT signin_refusals_reason_check CHECK (reason IN ('wrong password', 'password expired', 'account locked', 'account disabled',
    'no such account', 'account not permitted', 'no policy fits', 'not allowed', 'certificate not accepted', 'method not accepted', 'server couldn''t check', 'other'));

-- +goose Down
WITH gone AS (DELETE FROM signin_refusals WHERE reason IN ('account not permitted', 'no policy fits') RETURNING *)
INSERT INTO signin_refusals AS r (org_id, server_id, day, mac, kind, identity_key, account, reason, code, nas, nas_address, port, wifi, nas_port, first_at, last_at, total)
    SELECT org_id, server_id, day, mac, kind, identity_key, max(account), 'not allowed', code, nas, nas_address, port, wifi, nas_port, min(first_at), max(last_at), sum(total) FROM gone
    GROUP BY org_id, server_id, day, mac, kind, identity_key, code, nas, nas_address, port, wifi, nas_port
    ON CONFLICT (org_id, server_id, day, mac, kind, identity_key, reason, code, nas, nas_address, port, wifi, nas_port)
    DO UPDATE SET first_at = least(r.first_at, excluded.first_at), last_at = greatest(r.last_at, excluded.last_at), total = r.total + excluded.total;
ALTER TABLE signin_refusals DROP CONSTRAINT signin_refusals_reason_check;
ALTER TABLE signin_refusals ADD CONSTRAINT signin_refusals_reason_check CHECK (reason IN ('wrong password', 'password expired', 'account locked', 'account disabled',
    'no such account', 'not allowed', 'certificate not accepted', 'method not accepted', 'server couldn''t check', 'other'));
