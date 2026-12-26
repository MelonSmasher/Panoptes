-- +goose Up

-- Who added a server that reports something, so that whoever shuts somebody out sees that it goes on. For those from before, the
-- log of changes knows.
ALTER TABLE signin_servers ADD COLUMN created_by text, ADD CONSTRAINT signin_servers_created_by FOREIGN KEY (org_id, created_by) REFERENCES users;
ALTER TABLE lease_servers ADD COLUMN created_by text, ADD CONSTRAINT lease_servers_created_by FOREIGN KEY (org_id, created_by) REFERENCES users;
UPDATE signin_servers s SET created_by = u.user_id FROM audit_log l JOIN users u ON u.org_id = l.org_id AND u.user_id = l.actor_id
    WHERE l.org_id = s.org_id AND l.object_kind = 'signin_server' AND l.object_id = s.server_id AND l.action = 'signin_server.created' AND l.actor_kind = 'user';
UPDATE lease_servers s SET created_by = u.user_id FROM audit_log l JOIN users u ON u.org_id = l.org_id AND u.user_id = l.actor_id
    WHERE l.org_id = s.org_id AND l.object_kind = 'lease_server' AND l.object_id = s.server_id AND l.action = 'lease_server.created' AND l.actor_kind = 'user';

-- +goose Down
ALTER TABLE lease_servers DROP COLUMN created_by;
ALTER TABLE signin_servers DROP COLUMN created_by;
