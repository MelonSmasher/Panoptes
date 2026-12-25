//go:build integration

package results

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const isOff = `UPDATE device_block_state SET blocked_off = true, blocked_reason = 'harm_suspected' WHERE device_id = 'd1'`

func (w *world) allow(tx pgx.Tx, device string) {
	w.t.Helper()
	if err := AllowAllPorts(w.t.Context(), tx, "acme", "d1"); err != nil {
		w.t.Fatal(err)
	}
}

// waiters returns once so many transactions wait for a lock, or after five seconds.
func (w *world) waiters(n string) {
	for range 500 {
		if w.one(`SELECT count(*) FROM pg_locks WHERE NOT granted`) == n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Somebody lets one of the harmed devices in again. That says nothing about its neighbours, and the job that harmed it doesn't count anew.
func TestIntegrationBlocksAllowingOneKeepsTheRest(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	jobs := map[string]*enrichv1.Job{}
	for i, id := range []string{"d1", "d2", "d3"} {
		w.comes(id, []string{"192.0.2.11", "192.0.2.12", "192.0.2.13"}[i], usualTwo)
	}
	w.step(day)
	for _, id := range []string{"d1", "d2"} {
		jobs[id] = w.block(id)
		w.hangs(jobs[id])
	}
	w.exec(isOff)
	if err := pgx.BeginFunc(t.Context(), dbtest.AppOf(w.pool), func(tx pgx.Tx) error { w.allow(tx, "d1"); return nil }); err != nil {
		t.Fatal(err)
	}
	w.hangs(jobs["d1"]) // the bus has given it out twice, and this one comes late
	if n := w.one(`SELECT harm_count FROM device_block_state WHERE device_id = 'd1'`); n != "0" {
		t.Errorf("the same job counts again: harm %s", n)
	}
	w.hangs(w.block("d3"))
	if n := w.one(`SELECT count(*) FROM block_stops`); n == "0" {
		t.Error("three devices within a day, and the range goes on")
	}
}

// A device has been harmed once, and then once more in each of its two address spaces at the same moment. That's three times.
func TestIntegrationBlocksHarmInTwoSpacesAtOnce(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.device("d2")
	w.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w1', 'lab')`)
	w.bind("d2", "lab", "198.51.100.10")
	w.apply(w.found(w.askAlone("d2", "lab"), 0, complete, usualTwo, nil, nil))
	w.step(day)
	var jobs []*enrichv1.Job
	for id, space := range map[string]string{"d1": "lan", "d2": "lab"} {
		j := w.askAlone(id, space)
		w.apply(w.found(j, 0, complete, usualTwo, nil, nil))
		if j.GetBlock() == nil {
			t.Fatalf("no block for %s", id)
		}
		jobs = append(jobs, j)
	}
	// Meanwhile it turns out that the two are one, and that it has been harmed before.
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'd2', 'd1', $1)`, w.now)
	w.exec(`UPDATE device_block_state SET harm_count = 1 WHERE device_id = 'd1'`)
	owner, err := pgx.Connect(t.Context(), w.ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(context.WithoutCancel(t.Context())) }()
	for _, sql := range []string{ // whoever has counted waits here
		`CREATE FUNCTION public.wait_here() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock_shared(4711); RETURN NULL; END $$`,
		`GRANT EXECUTE ON FUNCTION public.wait_here TO PUBLIC`,
		`CREATE TRIGGER wait_here AFTER UPDATE OF harm_count ON public.device_block_state FOR EACH ROW EXECUTE FUNCTION public.wait_here()`,
	} {
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	gate, err := w.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gate.Rollback(t.Context()) }()
	if _, err := gate.Exec(t.Context(), `SELECT pg_advisory_xact_lock(4711)`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	for i, j := range jobs {
		res := w.blockResult(j, cutShort, 0, nil, nil, true, false, false, false)
		res.RunId = []string{"01RUNA", "01RUNB"}[i]
		go func() { done <- w.r.apply(t.Context(), res, w.now) }()
	}
	w.waiters("2")
	if err := gate.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if why := w.whyNot("d1"); why != BlockWhyHarmSuspected {
		t.Errorf("harmed three times: %q", why)
	}
}

// Two notifiers look at the same moment, and an administrator is just letting a device in again.
func TestIntegrationBlocksOneAlertForOneEpisode(t *testing.T) {
	t.Parallel()
	tells := func(w *world, hold <-chan struct{}, holding chan<- struct{}) error {
		return w.r.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
			if err := tellTrouble(ctx, tx, "acme", w.now); err != nil {
				return err
			}
			if hold != nil {
				close(holding)
				<-hold
			}
			return nil
		})
	}
	// Somebody has noticed yesterday that it's off, so that it's due now.
	due := func(t *testing.T) *world {
		w := blocksWorld(t, true)
		w.comes("d1", home, usualTwo)
		w.exec(isOff)
		if err := tells(w, nil, nil); err != nil {
			t.Fatal(err)
		}
		w.step(2 * day)
		return w
	}
	t.Run("two notifiers", func(t *testing.T) {
		t.Parallel()
		w := due(t)
		hold, holding, done := make(chan struct{}), make(chan struct{}), make(chan error, 2)
		go func() { done <- tells(w, hold, holding) }()
		<-holding
		go func() { done <- tells(w, nil, nil) }()
		w.waiters("1")
		close(hold)
		for range 2 {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		if n := len(w.told("d1", "device.rounds_off")); n != 1 {
			t.Errorf("%d alerts, want 1", n)
		}
	})
	t.Run("an administrator meanwhile", func(t *testing.T) {
		t.Parallel()
		w := due(t)
		admin, err := dbtest.AppOf(w.pool).Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = admin.Rollback(t.Context()) }()
		w.allow(admin, "d1")
		done := make(chan error, 1)
		go func() { done <- tells(w, nil, nil) }()
		w.waiters("1")
		if err := admin.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if n := len(w.told("d1", "device.rounds_off")); n != 0 {
			t.Errorf("%d alerts about a device that's allowed again", n)
		}
		if got := w.one(`SELECT told_off FROM device_block_state WHERE device_id = 'd1'`); got != "false" {
			t.Error("the next time won't be news")
		}
	})
}

// A day without a scan, or with a stop of the range, isn't one of the 14 on which everything was refused.
func TestIntegrationBlocksFourteenDaysWithoutAGap(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		skip    int
		stopped bool
	}{"a day without a scan": {skip: 8}, "the range is stopped at the end": {stopped: true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := blocksWorld(t, false)
			w.comes("d1", home, ports{80: {Protocol: "http"}})
			look := func() {
				w.hears()
				w.apply(w.found(w.askAlone("d1", "lan"), 0, complete, nil, []uint16{80}, nil))
				w.clean()
			}
			for n := range 16 {
				w.step(day)
				if c.stopped && n == 12 {
					w.exec(`INSERT INTO block_stops (org_id, stop_id, address_space_id, cidr, reason, created_at, until_at) VALUES ('acme', 's', 'lan', '192.0.2.0/24', 'x', $1, $2)`, w.now, w.now.Add(5*day))
				}
				if n != c.skip || c.skip == 0 {
					look()
				}
			}
			w.want("after 16 days", `SELECT port FROM active_services`, "80")
			for range 9 {
				w.step(day)
				look()
			}
			w.want("and after two whole weeks", `SELECT port FROM active_services`)
		})
	}
}
