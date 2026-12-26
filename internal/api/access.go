package api

import (
	"context"
	"fmt"
	"slices"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
)

// Lookup keys and enrollment tokens belong to the installation, and go on working when whoever made them
// can't sign in any more. Whoever shuts somebody out gets to see them, and can revoke them along with it.

// maxRevoked is how many can be revoked at once.
const maxRevoked = 1000

// accessQuery lists what a user has made that still opens something.
const accessQuery = `
	SELECT CASE k.kind WHEN 'script' THEN 4 ELSE 1 END AS kind, k.key_id AS id, k.name, k.created_at, k.last_used_at, k.expires_at, (k.paused_hash IS NOT NULL OR k.admin_hash IS NOT NULL), k.admin_hash IS NOT NULL
	FROM lookup_keys k WHERE k.org_id = $1 AND k.created_by = $2 AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > now())
	UNION ALL SELECT 2, t.token_id, coalesce(e.name, s.name), t.created_at, NULL, t.expires_at, (t.paused_hash IS NOT NULL OR t.admin_hash IS NOT NULL), t.admin_hash IS NOT NULL
	FROM enrollment_tokens t JOIN sites s USING (org_id, site_id) LEFT JOIN eyes e ON e.org_id = t.org_id AND e.eye_id = t.eye_id
	WHERE t.org_id = $1 AND t.created_by = $2 AND t.revoked_at IS NULL AND t.used_at IS NULL AND t.expires_at > now()
	UNION ALL SELECT 3, t.token_id, w.name, t.created_at, NULL, t.expires_at, (t.paused_hash IS NOT NULL OR t.admin_hash IS NOT NULL), t.admin_hash IS NOT NULL
	FROM worker_tokens t JOIN workers w USING (org_id, worker_id)
	WHERE t.org_id = $1 AND t.created_by = $2 AND t.revoked_at IS NULL AND t.used_at IS NULL AND t.expires_at > now()
	ORDER BY kind, created_at DESC, id`

func userAccess(ctx context.Context, q db.Querier, orgID, userID string) ([]*apiv1.UserAccess, error) {
	rows, _ := q.Query(ctx, accessQuery, orgID, userID)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.UserAccess, error) {
		a := &apiv1.UserAccess{}
		var created time.Time
		var used, expires *time.Time
		err := row.Scan(&a.Kind, &a.Id, &a.Name, &created, &used, &expires, &a.Paused, &a.TakesAdmin)
		a.CreatedAt, a.LastUsedAt, a.ExpiresAt = timestamp(&created), timestamp(used), timestamp(expires)
		return a, err
	})
	if err != nil {
		return nil, fmt.Errorf("listing what a user has made: %w", err)
	}
	return list, nil
}

// madeBy writes down who made a token.
func madeBy(ctx context.Context, tx pgx.Tx, table, tokenID string) error {
	who := caller(ctx)
	if _, err := tx.Exec(ctx, `UPDATE `+table+` SET created_by = $3 WHERE org_id = $1 AND token_id = $2`, who.orgID, tokenID, who.id); err != nil {
		return fmt.Errorf("writing down who made a token: %w", err)
	}
	return nil
}

// ListUserAccess implements the service.
func (s userService) ListUserAccess(ctx context.Context, req *connect.Request[apiv1.ListUserAccessRequest]) (*connect.Response[apiv1.ListUserAccessResponse], error) {
	orgID, id := caller(ctx).orgID, req.Msg.GetUserId()
	var known bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE org_id = $1 AND user_id = $2)`, orgID, id).Scan(&known); err != nil {
		return nil, fmt.Errorf("looking up a user: %w", err)
	}
	if !known {
		return nil, errNoUser
	}
	list, err := userAccess(ctx, s.pool, orgID, id)
	if err != nil {
		return nil, err
	}
	// The keys of these belong to the servers. They only take reports, which don't stop because somebody leaves.
	rows, _ := s.pool.Query(ctx, `SELECT name FROM signin_servers WHERE org_id = $1 AND created_by = $2 AND key_hash IS NOT NULL
		UNION ALL SELECT name FROM lease_servers WHERE org_id = $1 AND created_by = $2 AND key_hash IS NOT NULL ORDER BY name`, orgID, id)
	servers, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("listing the servers that a user has added: %w", err)
	}
	return connect.NewResponse(&apiv1.ListUserAccessResponse{Access: list, Servers: servers}), nil
}

// revokeAccess revokes some of what a user has made, with a row in the log for each. What has been used up
// or revoked in the meantime is fine. It returns what's left, some of which nobody could have seen before.
func (s *Server) revokeAccess(ctx context.Context, tx pgx.Tx, orgID, userID string, ids []string) (left []*apiv1.UserAccess, err error) {
	return s.revokeWith(ctx, tx, orgID, userID, ids, s.record)
}

// revokeWith is revokeAccess with another way to write a row in the log.
func (s *Server) revokeWith(ctx context.Context, tx pgx.Tx, orgID, userID string, ids []string, record func(context.Context, pgx.Tx, logged) error) (left []*apiv1.UserAccess, err error) {
	if len(ids) > maxRevoked {
		return nil, refuse(connect.CodeInvalidArgument, "up to %d keys and tokens can be revoked at once", maxRevoked)
	}
	if ids = slices.Compact(slices.Sorted(slices.Values(ids))); len(ids) > 0 {
		var theirs int
		if err := tx.QueryRow(ctx, `
			SELECT (SELECT count(*) FROM lookup_keys WHERE org_id = $1 AND created_by = $2 AND key_id = ANY ($3))
				+ (SELECT count(*) FROM enrollment_tokens WHERE org_id = $1 AND created_by = $2 AND token_id = ANY ($3))
				+ (SELECT count(*) FROM worker_tokens WHERE org_id = $1 AND created_by = $2 AND token_id = ANY ($3))`, orgID, userID, ids).Scan(&theirs); err != nil {
			return nil, fmt.Errorf("looking up what a user has made: %w", err)
		}
		if theirs != len(ids) {
			return nil, refuse(connect.CodeNotFound, "this user hasn't made all of these keys and tokens")
		}
		for _, one := range []struct{ action, sql string }{
			{"lookup_key.revoked", `UPDATE lookup_keys SET revoked_at = $4 WHERE org_id = $1 AND created_by = $2 AND key_id = ANY ($3) AND kind = 'lookup' AND revoked_at IS NULL RETURNING key_id, name`},
			{"script_key.revoked", `UPDATE lookup_keys SET revoked_at = $4 WHERE org_id = $1 AND created_by = $2 AND key_id = ANY ($3) AND kind = 'script' AND revoked_at IS NULL RETURNING key_id, name`},
			{"enrollment_token.revoked", `UPDATE enrollment_tokens SET revoked_at = $4 WHERE org_id = $1 AND created_by = $2 AND token_id = ANY ($3) AND revoked_at IS NULL AND used_at IS NULL RETURNING token_id, ''`},
			{"worker.token_revoked", `UPDATE worker_tokens t SET revoked_at = $4 FROM workers w WHERE t.org_id = $1 AND t.created_by = $2 AND t.token_id = ANY ($3) AND t.revoked_at IS NULL AND t.used_at IS NULL
				AND w.org_id = t.org_id AND w.worker_id = t.worker_id RETURNING w.worker_id, w.name`},
		} {
			rows, _ := tx.Query(ctx, one.sql, orgID, userID, ids, s.now())
			type thing struct{ ID, Name string }
			revoked, err := pgx.CollectRows(rows, pgx.RowToStructByPos[thing])
			if err != nil {
				return nil, fmt.Errorf("revoking what a user has made: %w", err)
			}
			for _, t := range revoked {
				if err := record(ctx, tx, logged{one.action, t.ID, t.Name, nil}); err != nil {
					return nil, err
				}
			}
		}
	}
	return userAccess(ctx, tx, orgID, userID)
}
