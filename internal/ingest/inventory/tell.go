package inventory

import (
	"context"
	"fmt"

	"github.com/melonsmasher/panoptes/internal/db"
)

// TellEye has the eye that reads a device get a new config at once, for those who can't write one themselves.
func TellEye(ctx context.Context, q db.Querier, org, id string) error {
	if _, err := q.Exec(ctx, `UPDATE eyes e SET config_incomplete_since = coalesce(e.config_incomplete_since, now()) FROM infrastructure_devices d
		WHERE d.org_id = $1 AND d.infrastructure_device_id = $2 AND e.org_id = $1 AND e.eye_id = d.poller_eye_id`, org, id); err != nil {
		return fmt.Errorf("inventory: having an eye get a new config: %w", err)
	}
	if _, err := q.Exec(ctx, `SELECT pg_notify('eye_config_incomplete', '')`); err != nil {
		return fmt.Errorf("inventory: having an eye get a new config: %w", err)
	}
	return nil
}
