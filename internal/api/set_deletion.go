package api

import (
	"context"
	"fmt"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

var errOnlyTheOwner = refuse(connect.CodePermissionDenied, "only the owner can have devices deleted")

// SetDeletion implements the service. Nobody can put back what's deleted, so it takes the owner, who has just confirmed who they are. To
// stop it takes any administrator, and never asks.
func (s settingsService) SetDeletion(ctx context.Context, req *connect.Request[apiv1.SetDeletionRequest]) (*connect.Response[apiv1.SetDeletionResponse], error) {
	who, r := caller(ctx), req.Msg
	var changed []logged
	if err := s.writeAgain(ctx, func(tx pgx.Tx) error {
		changed = nil
		var owner, byAge, byHand bool
		if err := tx.QueryRow(ctx, `SELECT u.owner, coalesce(d.by_age, false), coalesce(d.by_hand, false) FROM users u LEFT JOIN deletion_settings d USING (org_id) WHERE u.org_id = $1 AND u.user_id = $2`,
			who.orgID, who.id).Scan(&owner, &byAge, &byHand); err != nil {
			return fmt.Errorf("looking up what can be deleted: %w", err)
		}
		on := false
		for _, one := range []struct {
			was        bool
			is         *bool
			kind, name string
		}{{byAge, r.ByAge, "old_devices", "Old devices"}, {byHand, r.ByHand, "device_deletion", "Deleting devices"}} {
			switch {
			case one.is == nil || *one.is == one.was:
			case *one.is:
				on, changed = true, append(changed, logged{one.kind + ".on", one.kind, one.name, nil})
			default:
				changed = append(changed, logged{one.kind + ".off", one.kind, one.name, nil})
			}
		}
		if on && !owner {
			return errOnlyTheOwner
		}
		if err := s.asksIf(ctx, on, "having devices deleted"); err != nil {
			return err
		}
		if len(changed) == 0 {
			leaveOut(ctx)
			return nil
		}
		// Somebody else may change the other one meanwhile. How long devices stay isn't touched.
		if _, err := tx.Exec(ctx, `INSERT INTO deletion_settings (org_id, by_age, by_hand, set_at) VALUES ($1, coalesce($2, false), coalesce($3, false), $4)
			ON CONFLICT (org_id) DO UPDATE SET by_age = coalesce($2, deletion_settings.by_age), by_hand = coalesce($3, deletion_settings.by_hand), set_at = $4`, who.orgID, r.ByAge, r.ByHand, s.now()); err != nil {
			return fmt.Errorf("saying what can be deleted: %w", err)
		}
		for _, l := range changed {
			if err := s.record(ctx, tx, l); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	for _, l := range changed {
		s.log.InfoContext(ctx, "somebody has said whether devices are deleted", "what", l.action, "by", who.id)
	}
	return connect.NewResponse(&apiv1.SetDeletionResponse{}), nil
}
