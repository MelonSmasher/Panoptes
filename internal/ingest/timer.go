package ingest

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/identity/conventions"
	"github.com/melonsmasher/panoptes/internal/ingest/connected"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/leases"
	"github.com/melonsmasher/panoptes/internal/ingest/single"
)

// timerLock is the advisory lock that lets one process at a time do what the clock asks for.
const timerLock int64 = 0x70616e6f_00000301

// undoKept is how long it's known what a change to many devices did, for undoing it. That's possible for 30 days.
const undoKept = 31 * 24 * time.Hour

const (
	hourly = time.Hour
	daily  = 24 * time.Hour

	// quietEvery is how often to look for what has been quiet for too long, unless Freshness
	// is short.
	quietEvery = 2 * time.Minute
	// minFreshness is the shortest Freshness there can be. It's only good for tests.
	minFreshness = 10 * time.Second
)

// keepTime does what nobody sends a message for: claims whose wait is over, contests,
// absence, services that expire, and old rows.
func (i *Ingest) keepTime(ctx context.Context) error {
	var partitioned time.Time
	quiet := &chores{every: min(quietEvery, i.cfg.Freshness/10), steps: []step{i.takeSignIns, i.noticeQuiet, i.reviewSwitches, i.noticeSilentGear, i.recordDeletions}}
	tidy := &chores{every: hourly, steps: []step{i.expireDevices, i.tidy, i.dropLists, i.tidySwitches, i.ageErrors, i.countAtHome, i.noticeChanges, i.noteWatched, i.sweepDeleted}}
	// By itself, because it takes the longest.
	old := &chores{every: hourly, steps: []step{i.deleteOld}}
	last, doubt, person := "", false, false
	for ctx.Err() == nil {
		err := db.Alone(ctx, i.pool, timerLock, func(ctx context.Context) error {
			now := i.cfg.Now()
			var errs []error
			// By itself, so that nobody waits for what's below.
			clock, err := inventory.LookAtClock(ctx, i.pool)
			if err != nil {
				return err
			}
			// Once each time, and not for the first days of something new.
			if clock.Doubt && !doubt && clock.Trusted != nil || clock.Person && !person {
				i.log.WarnContext(ctx, clock.String()+". The doctor says more")
			}
			doubt, person = clock.Doubt, clock.Person
			if now.Sub(partitioned) >= daily {
				if err := inventory.MaintainPartitions(ctx, i.pool, inventory.Retention{History: i.cfg.HistoryKept}); err != nil {
					errs = append(errs, err)
				} else {
					partitioned = now
				}
			}
			steps := []step{i.indexReadings, i.syncCoverage, i.passTime, i.expireServices, i.forgetCharges, i.reviewVisitors, i.tellUnsure, i.nameByLease, quiet.do, tidy.do, old.do}
			return errors.Join(append(errs, i.tick(ctx, now, steps))...)
		})
		if ctx.Err() != nil {
			return nil //nolint:nilerr // told to stop
		}
		msg := ""
		if err != nil {
			msg = err.Error()
			if msg != last {
				i.log.WarnContext(ctx, "couldn't do everything that was due; trying again", "error", err)
			}
		}
		last = msg
		pause(ctx, i.cfg.Tick)
	}
	return nil
}

// connectionsKept is how long it's known when a device was connected, after it has left.
const connectionsKept = 365 * 24 * time.Hour

// noteConnections writes down when devices were connected. tidySwitches does it, before it deletes what that goes by.
func (i *Ingest) noteConnections(ctx context.Context, org string, now time.Time) error {
	done, err := connected.Run(ctx, i.pool, identity.OrgID(org), now)
	if n := done.LeftOut; n != i.leftOut[org] {
		if n > 0 {
			i.log.WarnContext(ctx, "couldn't write down when some addresses were connected, and went on without them", "addresses", n)
		}
		if i.leftOut == nil {
			i.leftOut = map[string]int{}
		}
		i.leftOut[org] = n
	}
	return err
}

// step is one of the things that are due now and then in an organization.
type step func(ctx context.Context, org string, now time.Time) error

// chores are steps that needn't be taken all the time. Each is due by itself, so that one that fails doesn't have all the others done
// again and again.
type chores struct {
	every time.Duration
	steps []step
	// last is when each was taken, or when it seems to have been: one that failed is due again a bit sooner.
	last map[string][]time.Time
}

// again is how long a chore waits that has failed, if it isn't due sooner anyway.
const again = 10 * time.Minute

// do takes those that are due in an organization.
func (c *chores) do(ctx context.Context, org string, now time.Time) error {
	if c.last == nil {
		c.last = map[string][]time.Time{}
	}
	if c.last[org] == nil {
		c.last[org] = make([]time.Time, len(c.steps))
	}
	var errs []error
	for n, step := range c.steps {
		if now.Sub(c.last[org][n]) < c.every {
			continue
		}
		c.last[org][n] = now
		if err := step(ctx, org, now); err != nil {
			errs = append(errs, err)
			if c.every > again {
				c.last[org][n] = now.Add(again - c.every)
			}
		}
	}
	return errors.Join(errs...)
}

// tick takes steps in every organization. What fails in one doesn't stop the rest.
func (i *Ingest) tick(ctx context.Context, now time.Time, steps []step) error {
	rows, _ := i.pool.Query(ctx, "SELECT org_id FROM organizations ORDER BY org_id")
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("ingest: listing the organizations: %w", err)
	}
	var errs []error
	for _, org := range orgs {
		for _, step := range steps {
			if err := step(ctx, org, now); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// passTime lets claims whose wait is over become devices, and judges the contests that go on.
func (i *Ingest) passTime(ctx context.Context, org string, now time.Time) error {
	err := i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error { return i.settle(ctx, tx, org, now, nil) })
	if err != nil && i.sortOut(ctx, org, now, err) {
		return nil // it's in the log, and the others are settled
	}
	return err
}

// noticeQuiet closes the bindings that nobody has seen for too long, though their collectors
// were listening, or because nobody is left to look, and marks the devices that are gone.
func (i *Ingest) noticeQuiet(ctx context.Context, org string, now time.Time) error {
	if i.turns == nil {
		i.turns = map[string]*inventory.Turn{}
	}
	if i.turns[org] == nil {
		i.turns[org] = inventory.NewTurn()
	}
	// Every attempt of this round starts at the same host. Keep the final
	// cursor even on failure so a broken batch can't starve the other hosts.
	turn := i.turns[org]
	start := *turn
	return i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error {
		n, err := loadNetwork(ctx, tx, org)
		if err != nil {
			return err
		}
		if err := syncPosts(ctx, tx, org, n, now); err != nil {
			return err
		}
		if err := tx.TellDisagreements(ctx, now); err != nil {
			return err
		}
		*turn = start
		return i.decideAbsence(ctx, tx, tx.AbsenceInTurn(now, turn), org, now, nil)
	})
}

// covered is what an ARP sweep is scheduled for.
type covered struct {
	Range, Space string
	Prefix       netip.Prefix
	Skipped      []netip.Prefix
	Interval     time.Duration
}

func (c covered) equal(o covered) bool {
	return c.Range == o.Range && c.Space == o.Space && c.Prefix == o.Prefix && c.Interval == o.Interval && slices.Equal(c.Skipped, o.Skipped)
}

// syncCoverage compares which addresses ARP sweeps are scheduled for with what's on record,
// and writes down what has changed, as of now. Only an address that's swept can be contested.
func (i *Ingest) syncCoverage(ctx context.Context, org string, now time.Time) error {
	return i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error {
		n, err := loadNetwork(ctx, tx, org)
		if err != nil {
			return err
		}
		// What the eye left out by itself the last time, such as its own addresses.
		left := map[string][]netip.Prefix{}
		var id string
		var skipped []netip.Prefix
		rows, _ := tx.Query(ctx, `SELECT target, skipped FROM collection_coverage WHERE org_id = $1 AND method = 'arp_sweep' AND target_kind = 'range'`, org)
		if _, err := pgx.ForEachRow(rows, []any{&id, &skipped}, func() error { left[id] = skipped; skipped = nil; return nil }); err != nil {
			return fmt.Errorf("ingest: reading what was skipped: %w", err)
		}
		// An eye that isn't coming back doesn't sweep anything any more. If nobody else does, there's
		// nothing to tell when a contest ends.
		gone, err := inventory.GoneEyes(ctx, tx, identity.OrgID(org), now)
		if err != nil {
			return err
		}
		want := map[string]covered{}
		silent := map[string]bool{}
		for _, r := range n.ranges {
			if g, left := gone[r.Eye]; left {
				if g.Silent {
					silent[r.ID] = true
				}
				continue
			}
			if every := n.rangeEvery(r.ID, "arp_sweep"); every > 0 {
				want[r.ID] = covered{
					Range: r.ID, Space: r.Space, Prefix: r.Prefix, Interval: every,
					Skipped: sortedPrefixes(append(n.exclusionsIn(r.Space, r.Prefix), left[r.ID]...)),
				}
			}
		}
		rows, _ = tx.Query(ctx, `SELECT range_id, address_space_id, cidr, skipped, sweep_interval FROM arp_coverage
			WHERE org_id = $1 AND covered_until IS NULL FOR UPDATE`, org)
		have, err := pgx.CollectRows(rows, pgx.RowToStructByPos[covered])
		if err != nil {
			return fmt.Errorf("ingest: reading the ARP coverage: %w", err)
		}
		for _, c := range have {
			if w, ok := want[c.Range]; ok && w.equal(c) {
				delete(want, c.Range)
				continue
			}
			if _, err := tx.Exec(ctx, `UPDATE arp_coverage SET covered_until = greatest(covered_from, $3), ended_silent = $4
				WHERE org_id = $1 AND range_id = $2 AND covered_until IS NULL`,
				org, c.Range, now, silent[c.Range]); err != nil {
				return fmt.Errorf("ingest: ending ARP coverage: %w", err)
			}
		}
		for _, r := range n.ranges {
			c, ok := want[r.ID]
			if !ok {
				continue
			}
			if _, err := tx.Exec(ctx, `INSERT INTO arp_coverage (org_id, range_id, covered_from, address_space_id, cidr, skipped, sweep_interval)
				VALUES ($1, $2, $3, $4, $5, $6, $7)`, org, c.Range, now, c.Space, c.Prefix, append([]netip.Prefix{}, c.Skipped...), c.Interval); err != nil {
				return fmt.Errorf("ingest: starting ARP coverage: %w", err)
			}
		}
		return nil
	})
}

// expireServices ends the services that haven't been announced again in time. Silence only
// counts while their eye was listening: after an outage or a gap, they get their time again.
func (i *Ingest) expireServices(ctx context.Context, org string, now time.Time) error {
	return i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error {
		if err := i.endUnwatchedServices(ctx, tx, org, now); err != nil {
			return err
		}
		return endServices(ctx, tx, `DELETE FROM passive_services WHERE org_id = $1 AND expires_at < $2::timestamptz - $3::interval
			AND EXISTS (SELECT 1 FROM eye_reception r WHERE r.org_id = $1 AND r.eye_id = reporter
				AND r.heard_until > expires_at AND r.heard_since + (expires_at - last_seen) < r.heard_until
				AND NOT EXISTS (SELECT 1 FROM collection_gaps g WHERE g.org_id = $1 AND g.eye_id = reporter
					AND g.lost_to >= last_seen AND g.lost_from <= expires_at AND g.lost_to + (expires_at - last_seen) >= r.heard_until))
			RETURNING `+endedColumns("")+`, $2, 'expired'`, org, now, time.Minute)
	})
}

// expireDevices retires the devices that nobody has seen for long enough.
//
// It goes by the trusted time: if the clock jumps ahead, everybody seems to be gone. In the first days there's none, and nobody has a reason to doubt
// the clock, so devices are hidden as ever. They come back when they're seen.
func (i *Ingest) expireDevices(ctx context.Context, org string, now time.Time) error {
	now, err := i.cfg.trustedAtFirst(ctx, i.pool, now)
	if err != nil {
		return err
	}
	const atATime = 200
	for {
		n := 0
		err := i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error {
			macs, err := conventions.Rules(ctx, tx, org)
			if err != nil {
				return fmt.Errorf("ingest: %w", err)
			}
			// One whose MAC has turned out not to be made up isn't retired yet. It's written down that it isn't, so it
			// isn't found a second time.
			// A visitor goes after a day, if nobody has decided anything about it (see is_kept). As long as it still has
			// an address, or a place on a switch, nobody has looked: an eye that was cut off can tell days later who had
			// which one, and a switch that doesn't answer hasn't said that anybody has left. But no eye
			// keeps anything for longer than longestWait, and in a network that everybody has left, nobody may ever tell.
			rows, _ := tx.Query(ctx, `SELECT device_id FROM devices d WHERE org_id = $1 AND status IN ('active', 'stale') AND kind <> 'infrastructure'
					AND last_seen <= greatest(CASE WHEN visitor_since IS NOT NULL AND last_seen <= $6 AND is_visitor(org_id, device_id)
							AND (last_seen <= $7 OR NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = d.org_id AND b.device_id = d.device_id AND b.closed_at IS NULL)
								AND NOT EXISTS (SELECT 1 FROM device_macs m JOIN locations l ON l.org_id = m.org_id AND l.mac = m.mac WHERE m.org_id = d.org_id AND m.device_id = d.device_id AND l.current)) THEN $6::timestamptz END, CASE WHEN randomized AND last_confirmed_alive IS NULL
							AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = d.org_id AND b.device_id = d.device_id AND b.closed_at IS NULL) THEN $5::timestamptz
						WHEN randomized THEN $2::timestamptz ELSE $3::timestamptz END) AND NOT known AND notes = ''
					AND NOT EXISTS (SELECT 1 FROM device_tags t WHERE t.org_id = d.org_id AND t.device_id = d.device_id)
					AND NOT EXISTS (SELECT 1 FROM device_names n WHERE n.org_id = d.org_id AND n.device_id = d.device_id AND n.source = 'user')
					AND NOT EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = d.org_id AND m.device_id = d.device_id AND m.by_hand)
				ORDER BY last_seen LIMIT $4`, org, now.Add(-expiryRandomized), now.Add(-expiry), atATime, now.Add(-expiryUnconfirmed), now.Add(-visitorExpiry), now.Add(-visitorExpiry-longestWait))
			ids, err := pgx.CollectRows(rows, pgx.RowTo[identity.DeviceID])
			if err != nil {
				return fmt.Errorf("ingest: finding old devices: %w", err)
			}
			if n = len(ids); n == 0 {
				return nil
			}
			st, err := i.engine.LoadDevices(ctx, tx, identity.OrgID(org), ids...)
			if err != nil {
				return err
			}
			ch, err := i.engine.With(macs).Expire(st, now)
			if err != nil {
				return err
			}
			return tx.Write(ctx, ch)
		})
		if err != nil || n < atATime {
			return err
		}
	}
}

// The engine's own defaults: 90 days, 30 for randomized MACs, and one for those that nothing
// vouches for.
const (
	expiry            = 90 * 24 * time.Hour
	expiryRandomized  = 30 * 24 * time.Hour
	expiryUnconfirmed = 24 * time.Hour
)

const (
	// chunksKept is how long to wait for the rest of a snapshot. An eye's outbox can be days
	// behind.
	chunksKept = 7 * 24 * time.Hour
	// listsKept is how long the lists of a run stay, after it arrived. The absence rules decide by
	// a run when it arrives, and then only go back to it for what wasn't decided yet.
	listsKept = 8 * 24 * time.Hour
)

// dropLists drops the lists of old runs, which can be long. The runs themselves stay.
//
// Those that ask who's there keep theirs: whom such a run has skipped still waits to be asked, for as long as the run is
// there to say so. See internal/enroll/server/looks.go. They're short, and there's one a day.
func (i *Ingest) dropLists(ctx context.Context, org string, now time.Time) error {
	now, err := i.cfg.trusted(ctx, i.pool, now)
	if err != nil {
		return err
	}
	const atATime = 1000
	for {
		tag, err := i.pool.Exec(ctx, `UPDATE collection_runs r SET silent = '[]', skipped = '{}', lists_dropped = true,
				errors = CASE WHEN jsonb_array_length(r.errors) > 1 THEN jsonb_build_array(r.errors -> 0) ELSE r.errors END
			FROM (SELECT org_id, eye_id, snapshot_id, started_at FROM collection_runs WHERE org_id = $1 AND received_at < $2 AND method <> 'engine_discovery'
				AND NOT lists_dropped AND (silent <> '[]' OR skipped <> '{}' OR jsonb_array_length(errors) > 1) LIMIT $3) AS old
			WHERE r.org_id = old.org_id AND r.eye_id = old.eye_id AND r.snapshot_id = old.snapshot_id AND r.started_at = old.started_at`, org, now.Add(-listsKept), atATime)
		if err != nil {
			return fmt.Errorf("ingest: dropping the lists of old runs: %w", err)
		}
		if tag.RowsAffected() < atATime {
			return nil
		}
	}
}

// tidy moves old bindings to the history, and deletes what nobody will ask for again.
func (i *Ingest) tidy(ctx context.Context, org string, now time.Time) error {
	now, err := i.cfg.trusted(ctx, i.pool, now)
	if err != nil {
		return err
	}
	// With a storage box's readings goes what people have said about its disks.
	if err := single.Expire(ctx, i.pool, org, now); err != nil {
		return err
	}
	if err := i.store.Archive(ctx, identity.OrgID(org), now.Add(-inventory.EvidenceKept)); err != nil {
		return err
	}
	kept := i.cfg.HistoryKept
	if kept == 0 {
		kept = inventory.DefaultHistoryKept
	}
	if err := i.store.ForgetMerged(ctx, identity.OrgID(org), now, now.Add(-kept)); err != nil {
		return err
	}
	rules, _, err := deletion.RulesOf(ctx, i.pool, org)
	if err != nil {
		return err
	}
	// Deletion by age requires rules.Kept watched days since last_seen, so keeping 2*rules.Kept covers the full
	// count even across long coverage gaps while bounding table growth.
	watchesKept := 2 * rules.Kept
	for _, s := range []struct {
		what, sql string
		before    time.Time
	}{
		{"chunks", `DELETE FROM snapshot_chunks WHERE org_id = $1 AND received_at < $2`, now.Add(-chunksKept)},
		{"parts of lists of leases", `DELETE FROM lease_parts WHERE org_id = $1 AND received_at < $2`, now.Add(-leases.PartsKept)},
		{"how full networks were", `DELETE FROM dhcp_scope_days WHERE org_id = $1 AND day < ($2::timestamptz AT TIME ZONE 'UTC')::date`, now.Add(-leases.ScopeDaysKept)},
		{"times that devices were connected", `DELETE FROM connections WHERE org_id = $1 AND until_at < $2`, now.Add(-min(connectionsKept, kept))},
		{"gaps", `DELETE FROM collection_gaps WHERE org_id = $1 AND lost_to < $2`, now.Add(-inventory.MissedKept)},
		{"days of ranges", `DELETE FROM range_days WHERE org_id = $1 AND day < ($2::timestamptz AT TIME ZONE 'UTC')::date`, now.Add(-inventory.LookedKept)},
		{"days of routers", `DELETE FROM router_days WHERE org_id = $1 AND day < ($2::timestamptz AT TIME ZONE 'UTC')::date`, now.Add(-inventory.LookedKept)},
		{"watched networks", `DELETE FROM network_watches WHERE org_id = $1 AND day < ($2::timestamptz AT TIME ZONE 'UTC')::date`, now.Add(-watchesKept)},
		{"signs at addresses", `DELETE FROM address_signs s WHERE s.org_id = $1 AND greatest(s.seen_on, s.spoken_for_on, s.listed_on, s.dhcp_on, s.entered_on) < ($2::timestamptz AT TIME ZONE 'UTC')::date
			AND NOT EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = s.org_id AND r.address_space_id = s.address_space_id AND r.cidr >>= s.ip)`, now.Add(-inventory.LookedKept)},
		{"who asked for addresses", `DELETE FROM address_askers WHERE org_id = $1 AND asked_on < ($2::timestamptz AT TIME ZONE 'UTC')::date`, now.Add(-inventory.LookedKept)},
		{"gateways that DHCP names", `DELETE FROM dhcp_gateways WHERE org_id = $1 AND named_on < ($2::timestamptz AT TIME ZONE 'UTC')::date`, now.Add(-inventory.LookedKept)},
		{"what DHCP gave", `DELETE FROM dhcp_given WHERE org_id = $1 AND given_on < ($2::timestamptz AT TIME ZONE 'UTC')::date`, now.Add(-leases.HeardFor)},
		{"answers to eyes", `DELETE FROM eye_answers WHERE org_id = $1 AND day < ($2::timestamptz AT TIME ZONE 'UTC')::date`, now.Add(-inventory.LookedKept)},
		{"what routers knew", `DELETE FROM router_answers WHERE org_id = $1 AND day < ($2::timestamptz AT TIME ZONE 'UTC')::date`, now.Add(-inventory.LookedKept)},
		{"whom routers reached", `DELETE FROM router_reached r WHERE org_id = $1 AND last_at < $2 AND NOT EXISTS (SELECT 1 FROM router_listings l
			WHERE l.org_id = r.org_id AND l.address_space_id = r.address_space_id AND l.ip = r.ip AND l.infrastructure_device_id = r.infrastructure_device_id
				AND l.context = r.context AND l.mac = r.mac AND l.end_at IS NULL)`, now.Add(-absence.StillThere - 24*time.Hour)},
		{"who was hidden from eyes", `DELETE FROM hidden_hosts WHERE org_id = $1 AND hidden_on < ($2::timestamptz AT TIME ZONE 'UTC')::date`, now.Add(-inventory.LookedKept)},
		// Until routers that call every entry reachable weren't believed any more, whoever had left was hidden by their word. It takes a
		// day to tell which those are. What was written down since then is right.
		{"who only seemed to be hidden", `DELETE FROM hidden_hosts h WHERE h.org_id = $1 AND EXISTS (SELECT 1 FROM rules_since WHERE rule = 'reached' AND since < $2 AND h.hidden_on <= (since AT TIME ZONE 'UTC')::date)
			AND (SELECT bool_or(s.reaches) AND NOT bool_or(s.shown) FROM router_listings l JOIN router_states s USING (org_id, infrastructure_device_id, context)
				WHERE l.org_id = h.org_id AND l.address_space_id = h.address_space_id AND l.ip = h.ip AND l.mac = h.mac)`, now.Add(-24 * time.Hour)},
		{"what routers still had of deleted devices", `SELECT tidy_deleted_entries($1, $2)`, now.Add(-lateReadings)},
		{"when devices started", `DELETE FROM infrastructure_starts WHERE org_id = $1 AND started_at < $2`, now.Add(-inventory.LookedKept)},
		{"passive records", `DELETE FROM passive_records WHERE org_id = $1 AND expires_at < $2`, now},
		{"watches", `DELETE FROM eye_watches WHERE org_id = $1 AND watched_until < $2`, now.Add(-inventory.EvidenceKept)},
		{"DHCP clients", `DELETE FROM dhcp_askers WHERE org_id = $1 AND received_at < $2`, now.Add(-askersKept)},
		{"unknown DHCP servers", `DELETE FROM dhcp_servers WHERE org_id = $1 AND NOT allowed AND last_seen < $2`, now.Add(-roguesKept)},
		{"refused DHCP servers", `UPDATE dhcp_segments SET refused = 0, last_refused_at = NULL WHERE org_id = $1 AND last_refused_at < $2`, now.Add(-roguesKept)},
		{"overheard sayings", `DELETE FROM overheard WHERE org_id = $1 AND stretch < $2`, now.Add(-overheardKept)},
		{"what it takes to undo changes to many devices", `DELETE FROM device_batch_changes c USING device_batches b
			WHERE c.org_id = $1 AND b.org_id = $1 AND b.batch_id = c.batch_id AND b.made_at < $2`, now.Add(-undoKept)},
		{"virtual gateways", `DELETE FROM virtual_gateways WHERE org_id = $1 AND last_seen < $2`, now.Add(-gatewayKept)},
		{"disputed addresses", `DELETE FROM address_disputes d WHERE org_id = $1 AND started_at < $2
			AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.device_id IS NOT DISTINCT FROM d.device_id AND b.address_space_id = d.address_space_id AND b.ip = d.ip AND b.closed_at IS NULL)`, now.Add(-daily)},
		{"address links", `DELETE FROM address_links WHERE org_id = $1 AND answered_at < $2`, now.Add(-2 * linkKept)},
		{"days of devices", fmt.Sprintf(`WITH old AS (DELETE FROM device_days WHERE org_id = $1 AND day < ($2::timestamptz AT TIME ZONE 'UTC')::date RETURNING device_id, day),
			kept AS (SELECT ($2::timestamptz AT TIME ZONE 'UTC')::date - %d AS since)
			INSERT INTO device_older_days AS o (org_id, device_id, days)
			SELECT $1::text, device_id, array_agg(day ORDER BY day) FROM old WHERE day >= (SELECT since FROM kept) GROUP BY device_id
			ON CONFLICT (org_id, device_id) DO UPDATE SET days = ARRAY(SELECT DISTINCT d FROM unnest(o.days || EXCLUDED.days) d
				WHERE d >= (SELECT since FROM kept) ORDER BY d)`, (inventory.DaysKept-inventory.EvidenceKept)/(24*time.Hour)), now.Add(-inventory.EvidenceKept)},
		{"older days of devices", `DELETE FROM device_older_days WHERE org_id = $1 AND days[cardinality(days)] < ($2::timestamptz AT TIME ZONE 'UTC')::date`, now.Add(-inventory.DaysKept)},
		{"responders", `DELETE FROM responders WHERE org_id = $1 AND kind = 'reflector' AND last_seen < $2`, now.Add(-reflectorFor)},
		{"responders of ranges that are gone", `DELETE FROM responders s WHERE org_id = $1 AND kind = 'proxy_arp' AND last_seen < $2 AND NOT ` + inventory.StillSwept, now},
		// A counter that got nowhere near the limit won't, once its runs have stopped coming. The others
		// stay as long as more of that hour's can arrive.
		{"small run counts", fmt.Sprintf(`DELETE FROM collection_run_counts WHERE org_id = $1 AND received < $2 AND n < %d`, i.cfg.caps.runs/10), now.Add(-2 * time.Hour)},
		{"run counts", `DELETE FROM collection_run_counts WHERE org_id = $1 AND received < $2`, now.Add(-longestWait - daily)},
	} {
		if _, err := i.pool.Exec(ctx, s.sql, org, s.before); err != nil {
			return fmt.Errorf("ingest: deleting old %s: %w", s.what, err)
		}
	}
	return i.forgetVisitorLeases(ctx, org, false)
}

// indexReadings takes device locks before draining the queue to match the
// order of a device deletion. A concurrent poll either precedes this snapshot
// or leaves a fresh queue entry.
func (i *Ingest) indexReadings(ctx context.Context, org string, now time.Time) error {
	if err := pgx.BeginFunc(ctx, i.pool, func(tx pgx.Tx) error { return single.Refresh(ctx, tx, org, "", now) }); err != nil {
		return err
	}
	return i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error {
		rows, err := tx.Query(ctx, `WITH ready AS (SELECT device_id FROM devices d JOIN single_reindex q USING(org_id,device_id)
 WHERE d.org_id=$1 ORDER BY device_id LIMIT 1000 FOR NO KEY UPDATE OF d SKIP LOCKED)
 DELETE FROM single_reindex WHERE org_id=$1 AND device_id IN (SELECT device_id FROM ready) RETURNING device_id`, org)
		if err != nil {
			return err
		}
		var id string
		_, err = pgx.ForEachRow(rows, []any{&id}, func() error { tx.Touch(identity.DeviceID(id)); return nil })
		return err
	})
}
