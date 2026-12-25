package whose

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Choice is what somebody says about a device by hand. It counts over whatever the sign-ins say, until somebody takes it back.
type Choice struct {
	// Ownership is Company or Personal. nil: that stays as it is. Unknown takes back what was said.
	Ownership *Ownership
	// Person is who has it or mainly uses it, as people call them, and Account their account if it's one that has signed in.
	// nil: that stays as it is. "" takes back what was said.
	Person  *string
	Account string
}

// ErrChoice means that something can't be said about a device.
var ErrChoice = errors.New("whose: that can't be said about a device")

// Choose writes down what somebody says about a device. The caller has locked it, and gives it a new version and an index
// trigger.
func Choose(ctx context.Context, tx pgx.Tx, org identity.OrgID, id identity.DeviceID, c Choice, user string, now time.Time) error {
	if o := c.Ownership; o != nil {
		switch *o {
		case Unknown:
			if err := takeBack(ctx, tx, org, id, "ownership", now); err != nil {
				return err
			}
		case Company, Personal:
			if err := choose(ctx, tx, org, id, "ownership", string(*o), "", user, now); err != nil {
				return err
			}
		default:
			return ErrChoice
		}
	}
	if p := c.Person; p != nil {
		if *p == "" {
			return takeBack(ctx, tx, org, id, "person", now)
		}
		if len(*p) > 512 {
			return ErrChoice
		}
		return choose(ctx, tx, org, id, "person", *p, c.Account, user, now)
	}
	return nil
}

func choose(ctx context.Context, tx pgx.Tx, org identity.OrgID, id identity.DeviceID, fact, value, person, user string, now time.Time) error {
	if _, err := tx.Exec(ctx, `INSERT INTO device_whose_choices (org_id, device_id, fact, value, person, chosen_by, chosen_at) VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (org_id, device_id, fact) DO UPDATE SET value = EXCLUDED.value, person = EXCLUDED.person, chosen_by = EXCLUDED.chosen_by, chosen_at = EXCLUDED.chosen_at, set_aside = false, set_aside_at = NULL`,
		org, id, fact, value, person, user, now); err != nil {
		return fmt.Errorf("whose: writing what somebody said: %w", err)
	}
	return nil
}

// takeBack leaves a fact to the sign-ins again. What was said about devices that are a part of this one now would count
// otherwise. They have it again once somebody takes them apart, see TakenApart.
func takeBack(ctx context.Context, tx pgx.Tx, org identity.OrgID, id identity.DeviceID, fact string, now time.Time) error {
	_, err := tx.Exec(ctx, `DELETE FROM device_whose_choices WHERE org_id = $1 AND device_id = $2 AND fact = $3`, org, id, fact)
	if err == nil {
		_, err = tx.Exec(ctx, `UPDATE device_whose_choices SET set_aside = true, set_aside_at = $4 WHERE org_id = $1 AND fact = $3 AND NOT set_aside
			AND device_id IN (SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $2)`, org, id, fact, now)
	}
	if err != nil {
		return fmt.Errorf("whose: taking back what somebody said: %w", err)
	}
	return nil
}

// TakenApart has what people said about a device count again, once it isn't a part of another one any more. since is when it became
// that: what had been taken back before stays so.
func TakenApart(ctx context.Context, tx pgx.Tx, org identity.OrgID, id identity.DeviceID, since time.Time) error {
	if _, err := tx.Exec(ctx, `UPDATE device_whose_choices SET set_aside = false, set_aside_at = NULL WHERE org_id = $1 AND set_aside_at >= $3
		AND (device_id = $2 OR device_id IN (SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $2))`, org, id, since); err != nil {
		return fmt.Errorf("whose: giving back what somebody said: %w", err)
	}
	return nil
}
