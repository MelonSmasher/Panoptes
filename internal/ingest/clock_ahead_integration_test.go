//go:build integration

package ingest

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// If only this program's clock is ahead, no clean-up takes that for the time, and if both are, none takes it before somebody has looked. A
// reading from when it was ahead doesn't make those before it old either.
func TestIntegrationCleaningUpWithAClockThatIsAhead(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w, owner := newWorldOn(t, d), d.Owner(t)
	i := w.ingest(t, Config{trusted: inventory.Trusted})
	now := time.Now().UTC()
	w.exec(t, `INSERT INTO collection_gaps (org_id, eye_id, message_id, reason, lost_from, lost_to, losses, received_at) VALUES ('acme', 'east', 'm', 'x', $1::timestamptz - interval '2 hours', $1, '[]', $1)`, now.Add(-time.Hour))
	w.exec(t, `INSERT INTO collection_runs (org_id, eye_id, snapshot_id, method, target_kind, target, address_space_id, cidr, started_at, completed_at, counted_from, counted_until, complete, received_at, config_version, rows, silent)
		VALUES ('acme', 'east', 's', 'arp_sweep', 'range', 'office', 'lan', '192.0.2.0/24', $1, $1, $1, $1, true, $1, 1, 1, '["192.0.2.9"]')`, now.Add(-time.Hour))
	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'sw1', 'sw1', '192.0.2.2', 'hq', 'lan')`)
	for _, at := range []time.Time{now.Add(-time.Hour), now.AddDate(1, 0, 0)} {
		w.exec(t, `INSERT INTO forwarding_polls (org_id, infrastructure_device_id, polled_at, received_at) VALUES ('acme', 'sw1', $1, $1)`, at)
	}
	w.exec(t, `INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at, last_at) VALUES ('acme', 'sw1', $1, 1, '0/1', $2, $2)`, macA, now.Add(-time.Hour))
	clean := func(what string, at time.Time, kept string) {
		t.Helper()
		for _, step := range []step{i.tidy, i.tidySwitches, i.dropLists} {
			if err := step(t.Context(), "acme", at); err != nil {
				t.Fatal(err)
			}
		}
		w.want(t, what, `SELECT (SELECT count(*) FROM collection_gaps) + (SELECT count(*) FROM collection_runs WHERE NOT lists_dropped) + (SELECT count(*) FROM forwarding_runs)
			+ (SELECT count(*) FROM forwarding_polls WHERE polled_at < now()) AS n`, kept)
	}
	clean("on an ordinary day", now, "4")
	clean("with a program that's a year ahead", now.AddDate(1, 0, 0), "4")

	// Both are a year ahead: all there is seems to be a year older.
	for _, sql := range []string{
		`UPDATE collection_gaps SET lost_from = lost_from - interval '1 year', lost_to = lost_to - interval '1 year'`,
		`UPDATE clock_state SET trusted = trusted - 365, last = last - 365, watched = 1, person = true`,
	} {
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	clean("with both a year ahead", now, "4")
	w.exec(t, `SELECT confirm_clock((now() AT TIME ZONE 'UTC')::date)`)
	clean("once somebody has said that the date is right", now, "3")
}

// Which disks of a storage box somebody has hidden goes with its readings, after a month without any. A clock that's ahead doesn't make them old.
func TestIntegrationWhatWasSaidAboutDisksWithAClockThatIsAhead(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	i := w.ingest(t, Config{trusted: inventory.Trusted})
	w.deliver(t, w.ingest(t, Config{}), w.sweep(w.at(0), macA+" 192.0.2.10"))
	w.approves(t, map[string]string{w.query(t, `SELECT device_id FROM bindings WHERE ip = '192.0.2.10'`)[0]: "192.0.2.10"})
	now := time.Now().UTC()
	clean := func(what string, read, at time.Time, kept string) {
		t.Helper()
		w.exec(t, `UPDATE single_approvals SET last_read_at = $1, disks = '{"1": {"Identity": "/data", "Hidden": true}}', stamps = jsonb_build_object('hrStorageTable', jsonb_build_object('At', $1::timestamptz))`, read)
		if err := i.tidy(t.Context(), "acme", at); err != nil {
			t.Fatal(err)
		}
		w.want(t, what, `SELECT count(*) FROM single_approvals WHERE disks <> '{}'`, kept)
	}
	clean("on an ordinary day", now.Add(-time.Hour), now, "1")
	clean("with a clock that's a year ahead", now.Add(-time.Hour), now.AddDate(1, 0, 0), "1")
	clean("after more than a month without a reading", now.AddDate(0, 0, -40), now, "0")
}

// Somebody deletes a device, and then the clock jumps ahead by 12 days. What was seen before the deletion is still dropped when it comes, and
// what's left of the device is looked for once more when a week is really over.
func TestIntegrationADeletionBeforeTheClockJumped(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w, owner := newWorldOn(t, d), d.Owner(t)
	set := func(sql string) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	w.deliver(t, w.ingest(t, Config{}), w.sweep(w.at(0), macA+" 192.0.2.10"))
	w.deletesAt(t, d, macA, time.Now().Add(-12*24*time.Hour))
	set(`UPDATE deleted_devices SET deleted_at = (SELECT max(deleted_at) FROM deleted_macs)`)
	looks := func() (e *evidence) {
		t.Helper()
		e = newEvidence("acme", time.Now(), &network{}, &Config{}, nil)
		if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error { return e.lookForDeletions(t.Context(), tx) }); err != nil {
			t.Fatal(err)
		}
		return e
	}
	hashes := func(what string, want int) {
		t.Helper()
		var n int
		if err := owner.QueryRow(t.Context(), `SELECT count(*) FROM deleted_macs`).Scan(&n); err != nil || n != want {
			t.Errorf("%s, %d deleted MAC addresses are known (%v), want %d", what, n, err, want)
		}
	}
	const swept = `SELECT swept_again_at IS NOT NULL AS again, seen_until IS NULL AS forgotten FROM deleted_devices`

	set(`UPDATE clock_state SET trusted = trusted - 12, last = (now() AT TIME ZONE 'UTC')::date, watched = 1, skipped = 11, person = false`)
	if e := looks(); !e.deletions || e.tooOld(time.Now().Add(-lateReadings-time.Hour)) {
		t.Errorf("after the jump, somebody looks out for deleted devices: %t, and evidence is dropped because of its age", e.deletions)
	}
	set(`SELECT delete_leftovers('acme')`)
	w.want(t, "after the jump", swept, "false false")
	hashes("after the jump", 1)

	set(`SELECT clock_right((now() AT TIME ZONE 'UTC')::date)`)
	if e := looks(); e.deletions || !e.tooOld(time.Now().Add(-lateReadings-12*24*time.Hour)) {
		t.Errorf("once the date is right, somebody still looks out for deleted devices: %t", e.deletions)
	}
	set(`SELECT delete_leftovers('acme')`)
	w.want(t, "once the date is right", swept, "true true")
	hashes("once the date is right", 0)
}

// In the first days, there's no trusted day yet. Devices are hidden as ever, but not because the clock jumps, or this program's alone is ahead.
func TestIntegrationHidingInTheFirstDays(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w, owner := newWorldOn(t, d), d.Owner(t)
	i := w.ingest(t, Config{trusted: inventory.Trusted, trustedAtFirst: inventory.TrustedAtFirst})
	for id, days := range map[string]int{"new": 20, "old": 100} {
		w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', $1, 1, 'mac', 'active', $2, false, $2, $2, $2)`, id, time.Now().AddDate(0, 0, -days))
	}
	const active = `SELECT device_id AS a FROM devices WHERE status <> 'retired' ORDER BY 1`
	for _, c := range []struct {
		what, clock string
		ahead       int
		want        []string
	}{
		{"the clock has jumped by 40 days", `UPDATE clock_state SET trusted = NULL, last = (now() AT TIME ZONE 'UTC')::date, watched = 2, skipped = 39, person = false`, 0, []string{"new", "old"}},
		{"only this program is a year ahead", `UPDATE clock_state SET watched = 2, skipped = 0`, 365, []string{"new"}},
		{"an ordinary day", `UPDATE clock_state SET watched = 3, skipped = 0`, 0, []string{"new"}},
	} {
		if _, err := owner.Exec(t.Context(), c.clock); err != nil {
			t.Fatal(err)
		}
		if err := i.expireDevices(t.Context(), "acme", time.Now().AddDate(0, 0, c.ahead)); err != nil {
			t.Fatal(err)
		}
		w.want(t, c.what, active, c.want...)
	}
}
