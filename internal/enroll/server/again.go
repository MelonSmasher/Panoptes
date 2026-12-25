package server

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
)

// lookAgain writes a config for each eye that has a login which may not be used any more, or is for somebody else now, or
// lacks one that may. What that depends on changes by itself: two devices claim an address, and later only one does.
func (f *Finisher) lookAgain(ctx context.Context) error {
	// Without a key, it couldn't give an eye the other logins, which that one has already. Finish says so.
	if NewDeviceSecrets(f.Configs.Secrets).Usable() != nil {
		return nil //nolint:nilerr // see above
	}
	rows, _ := f.Pool.Query(ctx, `SELECT DISTINCT org_id FROM infrastructure_devices WHERE poller_eye_id IS NOT NULL ORDER BY 1`)
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("enroll: looking for eyes with logins: %w", err)
	}
	var problems []error
	for _, org := range orgs {
		all, err := mayuse.Facts(ctx, f.Pool, org, "")
		if err != nil {
			problems = append(problems, err)
			continue
		}
		changed := map[string][]mayuse.Device{} // by eye
		var holdOnly []mayuse.Device
		for _, d := range all {
			switch {
			case mayuse.May(d.Asked) != d.Withheld || !d.Only().Equal(d.Told):
				changed[d.Eye] = append(changed[d.Eye], d)
			case d.PressOver || (d.Contested || d.ContestedSilent) != d.ContestHeld:
				holdOnly = append(holdOnly, d)
			}
		}
		for _, eye := range slices.Sorted(maps.Keys(changed)) {
			if err := f.giveOrTake(ctx, org, eye, changed[eye]); err != nil {
				problems = append(problems, err) // the others can still have theirs
			}
		}
		if len(holdOnly) > 0 {
			if err := f.syncHeld(ctx, org); err != nil {
				problems = append(problems, err)
			}
		}
	}
	return errors.Join(problems...)
}

// syncHeld ends presses for an address that are over, and updates contest_held_at for devices whose withheld reason and Only are unchanged, taking
// LockSettings and re-reading Facts inside the transaction so a concurrent settings update cannot be
// overwritten with stale pre-lock facts.
func (f *Finisher) syncHeld(ctx context.Context, orgID string) error {
	return pgx.BeginFunc(ctx, f.Pool, func(tx pgx.Tx) error {
		if err := LockSettings(ctx, tx, orgID); err != nil {
			return err
		}
		all, err := mayuse.Facts(ctx, tx, orgID, "")
		if err != nil {
			return err
		}
		var holdOnly []mayuse.Device
		for _, d := range all {
			if mayuse.May(d.Asked) == d.Withheld && d.Only().Equal(d.Told) && (d.PressOver || (d.Contested || d.ContestedSilent) != d.ContestHeld) {
				holdOnly = append(holdOnly, d)
			}
		}
		if len(holdOnly) == 0 {
			return nil
		}
		return noteTold(ctx, tx, orgID, holdOnly)
	})
}

// giveOrTake writes an eye's config again. It decides anew: what was read before may have changed.
func (f *Finisher) giveOrTake(ctx context.Context, orgID, eyeID string, changed []mayuse.Device) error {
	var version uint64
	err := pgx.BeginFunc(ctx, f.Pool, func(tx pgx.Tx) (err error) {
		if version, err = f.Configs.Write(ctx, tx, orgID, eyeID, 0); errors.Is(err, ErrNotEnrolled) {
			// It's shut out, and gets a config when it enrolls again. Configs.Write already holds LockSettings;
			// re-read Facts inside the lock so we never write stale pre-lock state.
			version = 0
			fresh, err := mayuse.Facts(ctx, tx, orgID, eyeID)
			if err != nil {
				return err
			}
			return noteTold(ctx, tx, orgID, fresh)
		}
		return err
	})
	if err != nil {
		return err
	}
	for _, d := range changed {
		only := d.Only()
		f.Log.InfoContext(ctx, "a login may be used again, or may not any more, or is for somebody else", "infrastructure_device", d.ID, "eye", eyeID,
			"withheld", string(mayuse.May(d.Asked)), "only_one_engine", only.Engine != nil, "only_macs", len(only.MACs), "version", version)
	}
	return nil
}
