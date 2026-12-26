package server

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/jackc/pgx/v5"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/singlemib/makers"
)

// lookAgain writes a config for each eye that has a login which may not be used any more, or is for somebody else now, or
// lacks one that may. What that depends on changes by itself: two devices claim an address, and later only one does.
func (f *Finisher) lookAgain(ctx context.Context) error {
	// Without a key, it couldn't give an eye the other logins, which that one has already. Finish says so.
	if NewDeviceSecrets(f.Configs.Secrets).Usable() != nil {
		return nil //nolint:nilerr // see above
	}
	rows, _ := f.Pool.Query(ctx, `SELECT DISTINCT org_id FROM infrastructure_devices WHERE poller_eye_id IS NOT NULL
		UNION SELECT DISTINCT org_id FROM single_approvals ORDER BY 1`)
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
			case d.Stale():
				changed[d.Eye] = append(changed[d.Eye], d)
			case d.PressOver || (d.Contested || d.ContestedSilent) != d.ContestHeld:
				holdOnly = append(holdOnly, d)
			}
		}
		singleAll, err := mayuse.SingleFacts(ctx, f.Pool, org, "")
		if err != nil {
			problems = append(problems, err)
			continue
		}
		singleChanged := map[string][]mayuse.SingleDevice{}
		for _, d := range singleAll {
			if !d.AuthFailed && (mayuse.May(d.Asked) != d.Withheld || !d.Only().Equal(d.Told)) {
				singleChanged[d.Eye] = append(singleChanged[d.Eye], d)
			}
		}
		eyesSet := map[string]bool{}
		for eye := range changed {
			eyesSet[eye] = true
		}
		for eye := range singleChanged {
			eyesSet[eye] = true
		}
		for _, eye := range slices.Sorted(maps.Keys(eyesSet)) {
			if err := f.giveOrTake(ctx, org, eye, changed[eye], singleChanged[eye]); err != nil {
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

// makersAgain writes a config for each eye that reads a device of which it's only known now who made it, or that it's somebody else, if
// the eye can ask that maker's devices for more. See package makers.
func (f *Finisher) makersAgain(ctx context.Context) error {
	if NewDeviceSecrets(f.Configs.Secrets).Usable() != nil {
		return nil //nolint:nilerr // as in lookAgain
	}
	rows, _ := f.Pool.Query(ctx, `WITH told AS (
			SELECT d.org_id, d.poller_eye_id AS eye_id, d.device_id, s.told_maker FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
			UNION ALL SELECT a.org_id, a.eye_id, a.device_id, a.told_maker FROM single_approvals a JOIN single_snmp_logins USING (org_id, login_id) WHERE a.kind = $2)
		SELECT DISTINCT t.org_id, t.eye_id FROM told t LEFT JOIN device_facts_now f ON f.org_id = t.org_id AND f.device_id = t.device_id AND f.fact = 'maker'
		WHERE t.told_maker <> CASE WHEN f.value = ANY ($1) THEN f.value ELSE '' END
			AND EXISTS (SELECT 1 FROM eye_keys k WHERE k.org_id = t.org_id AND k.eye_id = t.eye_id AND k.revoked_at IS NULL) ORDER BY 1, 2`,
		makers.All(), int32(enrollv1.SingleDevice_KIND_STORAGE))
	eyes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[changingEye])
	if err != nil {
		return fmt.Errorf("enroll: looking for devices whose maker is known now: %w", err)
	}
	var problems []error
	for _, e := range eyes {
		if err := f.giveOrTake(ctx, e.Org, e.ID, nil, nil); err != nil {
			problems = append(problems, err) // the others can still have theirs
		}
	}
	return errors.Join(problems...)
}

// changingEye is an eye that reads a device whose login is being changed.
type changingEye struct{ Org, ID string }

// changesAgain writes one config for each of those after the start. The version before doesn't know that a login can be on its way.
// If somebody has gone back to it for a while, the newest config can have the new login and not a word about the change, and what's
// noted about that config doesn't show it.
func (f *Finisher) changesAgain(ctx context.Context) error {
	if NewDeviceSecrets(f.Configs.Secrets).Usable() != nil {
		return nil //nolint:nilerr // as in lookAgain
	}
	if f.again == nil {
		rows, _ := f.Pool.Query(ctx, `SELECT DISTINCT d.org_id, d.poller_eye_id FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
			WHERE s.login_change_id IS NOT NULL AND d.poller_eye_id IS NOT NULL ORDER BY 1, 2`)
		eyes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[changingEye])
		if err != nil {
			return fmt.Errorf("enroll: looking whose logins are being changed: %w", err)
		}
		f.again = eyes // empty if there are none, and not nil
	}
	var problems []error
	f.again = slices.DeleteFunc(f.again, func(e changingEye) bool {
		err := f.giveOrTake(ctx, e.Org, e.ID, nil, nil)
		if err != nil {
			problems = append(problems, err) // the others can still have theirs, and this one is tried again
		}
		return err == nil
	})
	return errors.Join(problems...)
}

// syncHeld ends presses for an address that are over, and updates contest_held_at for devices about whose logins
// their eyes have been told what's right, taking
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
			if !d.Stale() && (d.PressOver || (d.Contested || d.ContestedSilent) != d.ContestHeld) {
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
func (f *Finisher) giveOrTake(ctx context.Context, orgID, eyeID string, changed []mayuse.Device, singleChanged []mayuse.SingleDevice) error {
	var version uint64
	err := pgx.BeginFunc(ctx, f.Pool, func(tx pgx.Tx) (err error) {
		if version, err = f.Configs.Write(ctx, tx, orgID, eyeID, 0); errors.Is(err, ErrNotEnrolled) {
			// It's shut out, and gets a config when it enrolls again. Configs.Write already holds LockSettings;
			// re-read Facts and SingleFacts inside the lock so we never write stale pre-lock state.
			version = 0
			fresh, err := mayuse.Facts(ctx, tx, orgID, eyeID)
			if err != nil {
				return err
			}
			freshSingle, err := mayuse.SingleFacts(ctx, tx, orgID, eyeID)
			if err != nil {
				return err
			}
			return errors.Join(noteTold(ctx, tx, orgID, fresh), noteSingleTold(ctx, tx, orgID, freshSingle))
		}
		return err
	})
	if err != nil {
		return err
	}
	for _, d := range changed {
		only, given := d.Only(), d.Given()
		f.Log.InfoContext(ctx, "a login may be used again, or may not any more, or is for somebody else", "infrastructure_device", d.ID, "eye", eyeID,
			"withheld", string(given.Why), "new_one_withheld", string(given.NextWhy), "only_one_engine", only.Engine != nil, "only_macs", len(only.MACs), "tied", only.Tied, "own_macs", len(only.Own), "version", version)
	}
	for _, d := range singleChanged {
		only := d.Only()
		f.Log.InfoContext(ctx, "a single-device login may be used again, or may not any more, or is for somebody else", "device", d.DeviceID, "eye", eyeID,
			"withheld", string(mayuse.May(d.Asked)), "only_one_engine", only.Engine != nil, "only_one_mac", len(only.MACs) > 0, "version", version)
	}
	return nil
}
