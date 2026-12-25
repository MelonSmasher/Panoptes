package devices

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// ChosenFacts returns what users said about a device besides its type, by fact.
func ChosenFacts(ctx context.Context, q db.Querier, org identity.OrgID, id identity.DeviceID) (map[string]string, error) {
	rows, _ := q.Query(ctx, `SELECT fact, value FROM device_fact_choices_now WHERE org_id = $1 AND device_id = $2`, org, id)
	out := map[string]string{}
	var fact, value string
	if _, err := pgx.ForEachRow(rows, []any{&fact, &value}, func() error { out[fact] = value; return nil }); err != nil {
		return nil, fmt.Errorf("classify: reading what users said: %w", err)
	}
	return out, nil
}

// TakenApart has what users said about a device count again, once it isn't a part of another one any more. That's also for
// the devices that it's made of.
func TakenApart(ctx context.Context, tx pgx.Tx, org identity.OrgID, id identity.DeviceID) error {
	if _, err := tx.Exec(ctx, `UPDATE device_fact_choices SET set_aside = false WHERE org_id = $1 AND set_aside
		AND (device_id = $2 OR device_id IN (SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $2))`, org, id); err != nil {
		return fmt.Errorf("classify: giving back what a user said: %w", err)
	}
	return UserEdit(ctx, tx, org, id)
}

// ChooseFact sets who made a device, its model or its system to what a user says. "" leaves it to the rules again, which
// look at the device within seconds. As with Choose, the caller gives the device a new version and an index trigger.
func ChooseFact(ctx context.Context, tx pgx.Tx, org identity.OrgID, id identity.DeviceID, fact, value, user string, now time.Time) error {
	if value != "" {
		if known, ok := classify.ParseChoice(fact, value); !ok || known != value {
			return fmt.Errorf("classify: %q can't be the %s of a device", value, fact)
		}
	}
	if value == "" {
		if _, err := tx.Exec(ctx, `DELETE FROM device_fact_choices WHERE org_id = $1 AND device_id = $2 AND fact = $3`, org, id, fact); err != nil {
			return fmt.Errorf("classify: taking back what a user said: %w", err)
		}
		// What was said about devices that are a part of this one now would count otherwise. They have it again once
		// somebody takes them apart.
		if _, err := tx.Exec(ctx, `UPDATE device_fact_choices SET set_aside = true WHERE org_id = $1 AND fact = $3 AND NOT set_aside
			AND device_id IN (SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $2)`, org, id, fact); err != nil {
			return fmt.Errorf("classify: taking back what a user said: %w", err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM device_facts WHERE org_id = $1 AND device_id = $2 AND fact = $3 AND clue = 'user'`, org, id, fact); err != nil {
			return fmt.Errorf("classify: taking back what a user said: %w", err)
		}
		return UserEdit(ctx, tx, org, id)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_fact_choices (org_id, device_id, fact, value, chosen_by, chosen_at) VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (org_id, device_id, fact) DO UPDATE SET value = EXCLUDED.value, chosen_by = EXCLUDED.chosen_by, chosen_at = EXCLUDED.chosen_at, set_aside = false`, org, id, fact, value, user, now); err != nil {
		return fmt.Errorf("classify: writing what a user said: %w", err)
	}
	// It counts from now on, and also for a device that the rules don't look at, because it's only known by its address.
	if _, err := tx.Exec(ctx, `INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ($1, $2, $3, $4, 1, false, 'user', '', '[]')
		ON CONFLICT (org_id, device_id, fact) DO UPDATE SET value = EXCLUDED.value, several = '{}', confidence = 1, probably = false, version = '', built_on = '', built_on_version = '', clue = 'user', place = '{}', rule = ''`,
		org, id, fact, value); err != nil {
		return fmt.Errorf("classify: writing what a user said: %w", err)
	}
	return UserEdit(ctx, tx, org, id)
}

// UserEdit bypasses pacing for a person's change. Keep the request on the stamped
// queue entry so an older decision finishing concurrently cannot clear it.
func UserEdit(ctx context.Context, tx pgx.Tx, org identity.OrgID, id identity.DeviceID) error {
	_, err := tx.Exec(ctx, `INSERT INTO classify_queue (org_id, device_id, baseline, user_edit) VALUES ($1, $2, false, true)
		ON CONFLICT (org_id, device_id) DO UPDATE SET stamp = EXCLUDED.stamp, baseline = false, user_edit = true`, org, id)
	return err
}
