package ingest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/keepaway"
)

// deleteOld deletes the devices that nobody has seen for as long as the organization keeps them. It does nothing where nobody
// has set how long that is.
//
// People are told a week before the first ones go, and every day how many went. All of that goes by the trusted time, as the database does when it
// looks at each of them: while there's doubt about the date, that week doesn't go by either.
func (i *Ingest) deleteOld(ctx context.Context, org string, now time.Time) error {
	now, err := i.cfg.trusted(ctx, i.pool, now)
	if err != nil {
		return err
	}
	rules, on, err := deletion.RulesOf(ctx, i.pool, org)
	if err != nil || !on {
		return err
	}
	if err := i.tellDeleted(ctx, org, now); err != nil {
		return err
	}
	state, err := deletion.StateOf(ctx, i.pool, org)
	if err != nil {
		return err
	}
	if _, told := state.From(now); !told {
		return i.announceDeletion(ctx, org, now, rules, state)
	}
	if err := i.choosing(ctx, pgx.ReadWrite, func(tx pgx.Tx) error { return deletion.NoteStaying(ctx, tx, org, now, rules) }); err != nil {
		return err
	}
	if err := i.announceHeld(ctx, org, now, rules); err != nil {
		return err
	}
	if !state.Due(now) {
		return nil
	}
	var orders []deletion.Order
	if err := i.choosing(ctx, pgx.ReadOnly, func(tx pgx.Tx) (err error) {
		orders, err = deletion.Old(ctx, tx, org, now, deletion.BatchLimit, i.failed.today(org, time.Now())...)
		return err
	}); err != nil {
		return errors.Join(err, deletion.Ran(ctx, i.pool, org, now, 0))
	}
	n, err := i.delete(ctx, org, orders, state.Announced)
	return errors.Join(err, deletion.Ran(ctx, i.pool, org, now, n))
}

// foresee says which old devices would be gone by a time.
func (i *Ingest) foresee(ctx context.Context, org string, at, now time.Time, rules deletion.Rules) (o *deletion.Outlook, err error) {
	err = i.choosing(ctx, pgx.ReadOnly, func(tx pgx.Tx) (err error) {
		o, err = deletion.Foresee(ctx, tx, org, at, now, rules)
		return err
	})
	return o, err
}

// choosing goes through all old devices, and gives up after a while: everything else that the clock asks for waits for it.
func (i *Ingest) choosing(ctx context.Context, mode pgx.TxAccessMode, look func(tx pgx.Tx) error) error {
	return pgx.BeginTxFunc(ctx, i.pool, pgx.TxOptions{AccessMode: mode}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, fmt.Sprintf("SET LOCAL statement_timeout = %d", deletion.ChooseFor.Milliseconds())); err != nil {
			return err
		}
		return look(tx)
	})
}

// undeletable are the devices that couldn't be deleted, by organization, and when that was. They'd be the first ones in each run, and
// keep it from the others. After a day they're tried again.
type undeletable map[string]map[string]time.Time

func (u undeletable) note(org, device string, now time.Time) {
	if u[org] == nil {
		u[org] = map[string]time.Time{}
	}
	u[org][device] = now
}

func (u undeletable) today(org string, now time.Time) []string {
	maps.DeleteFunc(u[org], func(_ string, at time.Time) bool { return now.Sub(at) >= daily })
	return slices.Collect(maps.Keys(u[org]))
}

// announceDeletion tells people that old devices go from next week on, if there are any.
func (i *Ingest) announceDeletion(ctx context.Context, org string, now time.Time, rules deletion.Rules, state deletion.State) error {
	o, err := i.foresee(ctx, org, now.Add(deletion.Notice), now, rules)
	if err != nil || len(o.Goes) == 0 {
		return err
	}
	return i.giveNotice(ctx, org, rules, len(o.Goes), len(o.Held), func(ctx context.Context, tx pgx.Tx, at time.Time) (bool, error) {
		if _, told := state.From(at); told { // the timer may have started before the previous notice
			return false, nil
		}
		return true, deletion.Announce(ctx, tx, org, at, slices.Concat(o.Held, o.Known, o.Alerted))
	})
}

// announceHeld tells people of those that the notice couldn't count, once somebody looks at their network again, or once nothing knows them any
// more and no alert is about them. They have a week from then on.
func (i *Ingest) announceHeld(ctx context.Context, org string, now time.Time, rules deletion.Rules) error {
	untold, err := deletion.Unannounced(ctx, i.pool, org, now)
	if err != nil || len(untold) == 0 {
		return err
	}
	o, err := i.foresee(ctx, org, now.Add(deletion.Notice), now, rules)
	if err != nil {
		return err
	}
	goes := slices.DeleteFunc(o.Goes, func(id string) bool { _, ok := slices.BinarySearch(untold, id); return !ok })
	if len(goes) == 0 {
		return nil
	}
	return i.giveNotice(ctx, org, rules, len(goes), len(o.Held), func(ctx context.Context, tx pgx.Tx, at time.Time) (bool, error) {
		return true, deletion.AnnounceHeld(ctx, tx, org, goes, at)
	})
}

// giveNotice tells people that so many devices go from next week on, and how many more wait, if note agrees at that moment. A week that nobody could
// hear of is none, so it doesn't begin before somebody would get the message.
func (i *Ingest) giveNotice(ctx context.Context, org string, rules deletion.Rules, devices, waiting int, note func(ctx context.Context, tx pgx.Tx, at time.Time) (bool, error)) error {
	return i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error {
		current, on, err := deletion.LockRules(ctx, tx, org)
		if err != nil || !on || current != rules {
			return err
		}
		if heard, err := deletion.WouldReach(ctx, tx, org); err != nil || !heard {
			return err
		}
		// The last trusted date can be weeks ago. Dating a new notice then would let devices go as soon as
		// somebody confirms the clock. Start the week only once the date is known, after the forecast and locks.
		var at time.Time
		var known bool
		if err := tx.QueryRow(ctx, `SELECT statement_timestamp(), watched IS NULL AND NOT person AND trusted_now() = now() FROM clock_state`).Scan(&at, &known); err != nil {
			return fmt.Errorf("ingest: dating the deletion notice: %w", err)
		}
		if !known {
			return nil
		}
		if ok, err := note(ctx, tx, at); err != nil || !ok {
			return err
		}
		tx.Event(&eventsv1.Event{OccurredAt: timestamppb.New(at), Detail: &eventsv1.Event_DeletionAnnounced{DeletionAnnounced: &eventsv1.DeletionAnnounced{
			Devices: uint64(devices), Waiting: uint64(waiting), From: timestamppb.New(at.Add(deletion.Notice)), //nolint:gosec // they're counts
			KeptDays: uint32(rules.Kept / daily), RandomizedDays: uint32(min(rules.Kept, rules.Randomized) / daily), //nolint:gosec // some years at most
		}}})
		return nil
	})
}

// tellDeleted tells people how many old devices went on each day that's over.
func (i *Ingest) tellDeleted(ctx context.Context, org string, now time.Time) error {
	// Without a lock, first: on most days there's nothing to tell.
	if state, err := deletion.StateOf(ctx, i.pool, org); err != nil || state.Total == 0 {
		return err
	}
	return i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error {
		if _, on, err := deletion.LockRules(ctx, tx, org); err != nil || !on {
			return err
		}
		days, err := deletion.Untold(ctx, tx, org, now)
		for _, d := range days {
			tx.Event(&eventsv1.Event{OccurredAt: timestamppb.New(now), Detail: &eventsv1.Event_DeletionDone{DeletionDone: &eventsv1.DeletionDone{
				Day: timestamppb.New(d.Day), Devices: uint64(d.Devices), //nolint:gosec // it's a count
			}}})
		}
		return err
	})
}

// Restore runs only in maintenance mode, as the owner. Finished restores
// never authorize more replay from the live timer.
//
// made is when the backup was made, and stopped when the installation has stopped that this one replaces, or zero if nobody knows.
func Restore(ctx context.Context, pool *pgxpool.Pool, dir string, made time.Time, replay string, stopped time.Time, log *slog.Logger) error {
	if dir == "" {
		return errors.New("missing deletion directory")
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return fmt.Errorf("cannot open deletion directory %q", dir)
	}
	limits := keepaway.File{Dir: dir}
	if err := limits.RecoverRestore(); err != nil {
		return fmt.Errorf("recovering limits after an interrupted restore: %w", err)
	}
	// It's the newest one, also if the clock was ahead at another one.
	rows, err := pool.Query(ctx, `INSERT INTO restores(org_id,restored_at,backup_from,replay_id)
		SELECT o.org_id,greatest(statement_timestamp(),(SELECT max(r.restored_at) + interval '1 millisecond' FROM restores r WHERE r.org_id = o.org_id)),$1,$2::text::uuid
		FROM organizations o RETURNING org_id,restored_at`, made, replay)
	if err != nil {
		return err
	}
	type marker struct {
		org string
		at  time.Time
	}
	markers, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (m marker, err error) { err = r.Scan(&m.org, &m.at); return })
	if err != nil {
		return err
	}
	var count int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM organizations").Scan(&count); err != nil {
		return err
	}
	if len(markers) != count {
		return errors.New("missing restore marker")
	}
	i := &Ingest{pool: pool, log: log, cfg: Config{Deletions: dir, Now: time.Now}}
	var publish []func() error
	var changed []string
	for _, m := range markers {
		missing, err := (deletion.Journal{Dir: dir}).Missing(m.org)
		if err != nil {
			return err
		}
		if missing {
			var recorded int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM deleted_devices WHERE org_id=$1 AND recorded_at IS NOT NULL`, m.org).Scan(&recorded); err != nil {
				return err
			}
			log.Warn("No local deletion journal was found. If this host was used before, check the deletions volume. This backup can bring devices back.", "org", m.org, "recorded_deletions", recorded)
		}
		// What somebody has said since the backup about where nobody is to go. Gear that was deleted since comes after that: it stays away.
		finish, err := limits.PrepareRestore(ctx, pool, m.org, stopped, log)
		if err != nil {
			return err
		}
		if finish != nil {
			publish = append(publish, finish)
			changed = append(changed, m.org)
		}
		if err := (deletion.Journal{Dir: dir}).RestoreGear(ctx, pool, m.org); err != nil {
			return err
		}
		if err := i.deleteAgain(ctx, m.org, m.at); err != nil {
			return err
		}
		if err := (deletion.Journal{Dir: dir}).SyncGear(ctx, pool, m.org); err != nil {
			return err
		}
	}
	if err := limits.PublishRestore(changed, replay, func() error {
		for _, finish := range publish {
			if err := finish(); err != nil {
				return err
			}
		}
		return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			for _, m := range markers {
				tag, err := tx.Exec(ctx, `UPDATE restores SET replayed_at=clock_timestamp() WHERE org_id=$1 AND restored_at=$2 AND replayed_at IS NULL`, m.org, m.at)
				if err != nil {
					return err
				}
				if tag.RowsAffected() != 1 {
					return errors.New("restore marker disappeared")
				}
			}
			return nil
		})
	}); err != nil {
		return err
	}
	if err := limits.ForgetBackups(); err != nil {
		log.Warn("what keeps eyes and workers away in a newer backup is still there; nobody needs it any more", "error", err)
	}
	if len(i.restoreKept) > 0 {
		log.Warn("Restore finished with devices kept. Review them before deleting them again.", "devices", i.restoreKept)
	}
	return nil
}

// KeepAway is for each start, before anything else: if the database was restored by a version that didn't know what has kept eyes and workers away
// since the backup, or not all of it, that comes back now. If it fails, the installation starts all the same, as it has done until now. Nobody writes
// anything down then, and the doctor says so.
func KeepAway(ctx context.Context, pool *pgxpool.Pool, dir string, log *slog.Logger) error {
	rows, _ := pool.Query(ctx, `SELECT org_id FROM organizations ORDER BY 1`)
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("ingest: %w", err)
	}
	for _, org := range orgs {
		err = errors.Join(err, keepaway.File{Dir: dir}.CatchUp(ctx, pool, org, log))
	}
	return err
}

// recordDeletions writes down outside of the database what a restore mustn't lose. Whoever changes any of that has done so already, unless it failed.
func (i *Ingest) recordDeletions(ctx context.Context, org string, _ time.Time) error {
	j := deletion.Journal{Dir: i.cfg.Deletions}
	return errors.Join(j.CatchUp(ctx, i.pool, org), j.SyncGear(ctx, i.pool, org), keepaway.File{Dir: i.cfg.Deletions}.Sync(ctx, i.pool, org))
}

// deleteAgain deletes what people had deleted before, and what a restore has brought back.
func (i *Ingest) deleteAgain(ctx context.Context, org string, _ time.Time) error {
	if i.cfg.Deletions == "" {
		return nil
	}
	journal := deletion.Journal{Dir: i.cfg.Deletions}
	err := journal.CatchUp(ctx, i.pool, org)
	var restored bool
	if qerr := i.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM restores WHERE org_id = $1)`, org).Scan(&restored); qerr != nil {
		return errors.Join(err, fmt.Errorf("ingest: %w", qerr))
	}
	if !restored {
		return err
	}
	orders, left, aerr := journal.Again(ctx, i.pool, org)
	if err = errors.Join(err, aerr); err != nil {
		return err
	}
	for _, l := range left {
		err = errors.Join(err, i.keptBack(ctx, org, l.Device, l.Why))
	}
	if err != nil {
		return err
	}
	_, err = i.delete(ctx, org, orders, nil)
	return err
}

// keptBack says that a device which people had deleted is back after a restore, and stays. The journal forgets it, so that it
// doesn't go later without anybody being asked, and so this is only said once.
func (i *Ingest) keptBack(ctx context.Context, org, device, why string) error {
	elsewhere, err := (deletion.Journal{Dir: i.cfg.Deletions}).Forget(ctx, i.pool, org, device)
	if err != nil {
		return err
	}
	note, args := org+"/"+device+" ("+why+")", []any{"org", org, "device", device, "why", why}
	if len(elsewhere) > 0 {
		others := "not in this backup, and an older one would bring them back: " + strings.Join(elsewhere, ", ")
		note += "; deleted together with it, " + others
		args = append(args, "deleted_together_with_it", others)
	}
	i.restoreKept = append(i.restoreKept, note)
	i.log.Warn("a restore has brought back a device that was deleted, and it isn't deleted again by itself. If it should go, delete it once more", args...)
	return nil
}

// errRefused undoes what a transaction has deleted, because something that goes with it has to stay.
var errRefused = errors.New("refused")

// delete deletes devices, and those that only go together in one transaction. There are only such after a restore, when nobody else
// is at work: several in one don't keep to the order of locks (see deletion.Delete).
// It returns how many went. By age, it stops after a minute.
func (i *Ingest) delete(ctx context.Context, org string, orders []deletion.Order, announced *time.Time) (int, error) {
	n, tried, inARow := map[deletion.Refusal]int{}, 0, 0
	var errs []error
	var allParts, allMACs []string
	began := time.Now()
	for _, all := range deletion.Together(orders) {
		if all[0].How == deletion.ByAge && time.Since(began) >= i.cfg.deleteFor {
			break
		}
		tried += len(all)
		var groupParts, groupMACs []string
		var why deletion.Refusal
		var refused deletion.Order
		var err error
		for range deletion.Attempts {
			if err = pgx.BeginFunc(ctx, i.pool, func(tx pgx.Tx) (err error) {
				groupParts, groupMACs = nil, nil
				if all[0].How == deletion.Again {
					// The whole group keeps its choices and tries if any one of its devices has to stay.
					if err := inventory.LockPictures(ctx, tx, identity.OrgID(org)); err != nil {
						return fmt.Errorf("ingest: waiting for the settings of pictures: %w", err)
					}
					for _, o := range all {
						if _, ok, err := deletion.LetGo(ctx, tx, org, o.Device, "", i.cfg.Now(), false); err != nil {
							return err
						} else if !ok {
							why, refused = deletion.InSettings, o
							return errRefused
						}
					}
				}
				if all[0].How == deletion.ByAge {
					if err := inventory.LockPictures(ctx, tx, identity.OrgID(org)); err != nil {
						return err
					}
					if ok, err := deletion.HoldNotice(ctx, tx, org, announced); err != nil || !ok {
						why = deletion.Off
						return err
					}
				}
				for _, o := range all {
					var parts, macs []string
					if why, parts, macs, err = deletion.DeleteDeferred(ctx, tx, o); err != nil {
						return err
					} else if why != "" {
						refused = o
						return errRefused
					}
					groupParts = append(groupParts, parts...)
					groupMACs = append(groupMACs, macs...)
				}
				return nil
			}); !deletion.Retry(err) {
				break
			}
		}
		if err != nil && !errors.Is(err, errRefused) {
			// After a rollback the database may know more tables than we do. Refuse
			// deletion, but let the hourly pass finish. Restore must still fail.
			if all[0].How == deletion.ByAge && errors.Is(err, deletion.ErrLists) {
				break
			}
			errs = append(errs, err)
			// One device that can't be deleted keeps nobody from deleting the others, unless it's the same for all.
			if errors.Is(err, deletion.ErrLists) || ctx.Err() != nil {
				break
			}
			if all[0].How == deletion.ByAge {
				i.failed.note(org, all[0].Device, time.Now())
			}
			if inARow++; inARow == 3 {
				break
			}
			continue
		}
		inARow = 0
		if err == nil {
			allParts = append(allParts, groupParts...)
			allMACs = append(allMACs, groupMACs...)
		}
		if all[0].How == deletion.ByAge && why == deletion.Off {
			break
		}
		n[why] += len(all)
		if refused.How == deletion.Again {
			reason := map[deletion.Refusal]string{deletion.InSettings: "it is a network device in the settings", deletion.InUse: "devices still count as plugged into this switch", deletion.NotBefore: "the deletion time is outside this restore interval", deletion.Changed: "the owners have changed"}[why]
			if reason == "" {
				errs = append(errs, fmt.Errorf("restore refused deletion of %s: %s", refused.Device, why))
				break
			}
			others := slices.DeleteFunc(slices.Clone(all), func(o deletion.Order) bool { return o.Device == refused.Device })
			for _, l := range append([]deletion.Left{{Device: refused.Device, Why: reason}}, deletion.With(refused, others)...) {
				if err := i.keptBack(ctx, org, l.Device, l.Why); err != nil {
					errs = append(errs, err)
				}
			}
		}
	}
	if len(allParts) > 0 || len(allMACs) > 0 {
		// Nobody knows these MAC addresses any more after this, so it's also done if the program is about to end. A restore takes as long as it takes.
		rawCtx, cancel := context.WithoutCancel(ctx), context.CancelFunc(func() {})
		if orders[0].How != deletion.Again {
			rawCtx, cancel = context.WithTimeout(rawCtx, 60*time.Second)
		}
		defer cancel()
		if err := deletion.DropRaw(rawCtx, i.pool, org, allParts, allMACs); err != nil {
			errs = append(errs, err)
		}
	}
	if n[""] > 0 || len(orders) > 0 && orders[0].How == deletion.ByAge {
		i.log.InfoContext(ctx, "deleted devices", "org", org, "how", orders[0].How, "devices", n[""], "refused", tried-n[""], "left", len(orders)-tried)
	}
	return n[""], errors.Join(errs...)
}

// noteWatched notes down for each site in which hours all eyes that look at it were heard of, whichever site they're at. Deletion by age
// only counts days that somebody was watching, and each eye can have networks that no other one sees.
//
// An eye that was heard of in the future says nothing about now: the clock was ahead then, and has been set back. Until that time comes,
// nobody can tell whether the eye is still there.
func (i *Ingest) noteWatched(ctx context.Context, org string, now time.Time) error {
	if _, err := i.pool.Exec(ctx, `INSERT INTO watched_days AS w (org_id, site_id, day, hours)
		SELECT $1, s.site_id, ($2::timestamptz AT TIME ZONE 'UTC')::date, 1 << extract(hour FROM $2::timestamptz AT TIME ZONE 'UTC')::integer
		FROM eye_sites($1) s LEFT JOIN eye_reception r ON r.org_id = $1 AND r.eye_id = s.eye_id
		GROUP BY s.site_id HAVING bool_and(coalesce(r.heard_until > $2::timestamptz - interval '1 hour' AND r.heard_until <= $2::timestamptz + $3::interval, false))
		ON CONFLICT (org_id, site_id, day) DO UPDATE SET hours = w.hours | EXCLUDED.hours WHERE w.hours & EXCLUDED.hours = 0`, org, now, clockTolerance); err != nil {
		return fmt.Errorf("ingest: noting who was watching: %w", err)
	}
	return nil
}

// sweepDeleted removes what others had still been writing about a device when it was deleted.
func (i *Ingest) sweepDeleted(ctx context.Context, org string, _ time.Time) error {
	n, err := deletion.Leftovers(ctx, i.pool, org)
	if errors.Is(err, deletion.ErrLists) {
		i.log.WarnContext(ctx, "skipping device deletion until the lists of tables agree", "org", org, "error", err)
		return nil
	}
	if n > 0 {
		i.log.InfoContext(ctx, "removed what came about devices after they were deleted", "org", org, "devices", n)
	}
	return err
}
