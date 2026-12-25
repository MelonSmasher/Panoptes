//go:build integration

package results

import (
	"context"
	"encoding/json"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Everything is refused on IPv4, and a port is open on IPv6. So the worker does the block there, and the job isn't over.
func TestIntegrationBlocksOneAddressRefusesEverything(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.newcomer("d1", home, "2001:db8::10")
	at := func(j *enrichv1.Job, six bool) int {
		for i, target := range j.GetTargets() {
			if (len(target.GetIp()) == 16) == six {
				return i
			}
		}
		t.Fatal("the job lacks an address")
		return 0
	}
	both := func(j *enrichv1.Job, four ports, closed []uint16) {
		res := w.found(j, at(j, false), complete, four, closed, nil)
		res.Targets = append(res.Targets, w.found(j, at(j, true), complete, usualTwo, nil, nil).Targets...)
		w.apply(res)
	}
	both(w.askAlone("d1", "lan"), usualTwo, nil)
	w.step(day)
	j := w.askAlone("d1", "lan")
	if j.GetBlock() == nil {
		t.Fatal("no block")
	}
	both(j, nil, []uint16{22, 80})
	if n := w.one(`SELECT count(*) FROM enrichment_jobs WHERE finished_at IS NULL`); n != "1" {
		t.Error("the job is over, and its block may be running")
	}
	if !w.cancel("d1") {
		t.Error("there's nothing to cancel")
	}
	none := w.blockResult(j, refused, 0, nil, nil, false, false, false, false)
	none.Targets = nil
	w.apply(none)
	if n := w.one(`SELECT count(*) FROM enrichment_jobs WHERE finished_at IS NULL`); n != "0" {
		t.Error("and it isn't over after that")
	}
}

// A worker is killed in the middle of a block, and can't say how the device took it. The next one refuses the job, because it's the
// second time that it's given out.
func TestIntegrationBlocksAWorkerWasKilled(t *testing.T) {
	t.Parallel()
	again := func(w *world, j *enrichv1.Job) {
		res := w.blockResult(j, refused, 0, nil, nil, false, false, false, false)
		res.Targets, res.Delivery = nil, 2
		w.apply(res)
	}
	t.Run("by hand", func(t *testing.T) {
		t.Parallel()
		w := blocksWorld(t, false)
		w.comes("d1", home, usualTwo)
		if err := w.everyPort("d1"); err != nil {
			t.Fatal(err)
		}
		again(w, w.issue()[0])
		w.step(roundRetry)
		jobs := w.issue()
		if len(jobs) != 1 || jobs[0].GetBlock() != nil {
			t.Fatalf("the same ports again, without a usual scan before them: %v", jobs)
		}
		w.apply(w.found(jobs[0], 0, complete, usualTwo, nil, nil))
		if jobs = w.issue(); len(jobs) != 1 || jobs[0].GetBlock() == nil {
			t.Errorf("it's well, and the round doesn't go on: %v", jobs)
		}
	})
	t.Run("daily", func(t *testing.T) {
		t.Parallel()
		w := blocksWorld(t, true)
		w.comes("d1", home, usualTwo)
		w.step(day)
		again(w, w.block("d1"))
		w.step(day)
		w.looksAt("d1", nil) // it hangs
		w.step(day)
		w.looksAt("d1", usualTwo)
		w.step(day)
		w.hangs(w.block("d1"))
		if n := w.one(`SELECT harm_count FROM device_block_state WHERE device_id = 'd1'`); n != "1" {
			t.Errorf("harm %s: the silence after the first one counts as sleep", n)
		}
	})
}

// A block came across a port that says nothing. That it's switched off since is no reason to ask it.
func TestIntegrationBlocksListenedToOutlivesTheSwitch(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.comes("d2", "192.0.2.11", usualTwo) // this one never had a block, and the port is known from somewhere else
	w.exec(`UPDATE active_services SET port = 5123, protocol = '', data = '' WHERE device_id = 'd2' AND port = 80`)
	w.step(day)
	j := w.block("d1")
	w.apply(w.blockResult(j, complete, j.GetBlock().GetEndPort(), ports{5123: {}}, nil, false, false, false, false))
	w.exec(`UPDATE organizations SET whole_blocks = false`)
	w.step(day)
	for id, want := range map[string]bool{"d1": false, "d2": true} {
		tcp, err := contract.PortsIn(w.askAlone(id, "lan").GetProfile().GetTcpPorts())
		if err != nil || tcp.Has(5123) != want {
			t.Errorf("%s: the usual scan tries it: %v, want %v (%v)", id, tcp.Has(5123), want, err)
		}
	}
}

// Whoever lifts the constant for everybody asks people again, since their yes was about a trial.
func TestLiftingItAsksAgain(t *testing.T) {
	t.Parallel()
	if !wholeBlocksAllowed {
		return
	}
	entries, err := fs.ReadDir(db.Migrations(), ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), "_every_port_asks_again.sql") {
			return
		}
	}
	t.Error("wholeBlocksAllowed is on. Then a migration ..._every_port_asks_again.sql has to set organizations.whole_blocks and every_port_answered to false: a yes from a trial with some devices isn't one for all of them")
}

// Every worker asks which jobs are cancelled, every 20 seconds, whether blocks are on or not. That mustn't go through all jobs.
func TestIntegrationCancelledJobsAreFoundQuickly(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.newcomer("d1", home)
	w.exec(`INSERT INTO enrichment_jobs (org_id, job_id, device_id, address_space_id, issued_at, start_before, job, finished_at, outcome)
		SELECT 'acme', 'job-' || n, 'd1', 'lan', $1::timestamptz, $1, '', $1, 'complete' FROM generate_series(1, 5000) n`, w.now)
	owner, err := pgx.Connect(t.Context(), w.ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(t.Context()) }()
	if _, err := owner.Exec(t.Context(), `ANALYZE`); err != nil {
		t.Fatal(err)
	}
	var body string
	if err := owner.QueryRow(t.Context(), `SELECT prosrc FROM pg_proc WHERE proname = 'cancelled_jobs' AND pronamespace = 'public'::regnamespace`).Scan(&body); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if err := owner.QueryRow(t.Context(), `EXPLAIN (ANALYZE, TIMING OFF, FORMAT JSON) `+strings.ReplaceAll(body, "p_nkey", `'U' || repeat('A', 55)`)).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var plans []struct{ Plan step }
	if err := json.Unmarshal(raw, &plans); err != nil {
		t.Fatal(err)
	}
	if n := int(plans[0].Plan.work()); n > 100 {
		t.Errorf("it reads %d rows, and none is cancelled", n)
	}
}

// An eye goes through a big network every 20 to 30 minutes. A round by hand waits for that.
func TestIntegrationBlocksARoundWaitsForTheEye(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, false)
	see := func() {
		w.exec(`UPDATE bindings SET last_confirmed_alive = $1`, w.now)
		w.exec(`UPDATE devices SET last_seen = $1`, w.now)
	}
	w.newcomer("d1", home)
	j := w.askAlone("d1", "lan")
	see()
	w.apply(w.found(j, 0, complete, nil, nil, nil))
	if err := w.everyPort("d1"); err != nil {
		t.Fatal(err)
	}
	for minute := range 29 {
		for _, j := range w.issue() {
			if !j.GetBlock().GetEyeSaw() {
				t.Fatalf("minute %d: a block that doesn't know of the eye", minute)
			}
			res := w.blockResult(j, cutShort, 0, nil, nil, false, false, false, false)
			res.BlockTriedTo = 250
			w.apply(res)
		}
		w.step(time.Minute)
	}
	see()
	w.clean()
	if st := w.progress("d1"); st.TriedPorts != 250 || !st.ManualRunning {
		t.Errorf("the eye has seen it after 29 minutes, and %d ports count, going on: %v", st.TriedPorts, st.ManualRunning)
	}
}

// People hear of the third harm at once, as of the first two, and not once more a day later.
func TestIntegrationBlocksTheThirdHarmIsToldAtOnce(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	tell := func() int {
		t.Helper()
		if err := w.r.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error { return tellTrouble(ctx, tx, "acme", w.now) }); err != nil {
			t.Fatal(err)
		}
		return len(w.told("d1", "device.rounds_off"))
	}
	for n := range 3 {
		w.step(day)
		w.exec(`UPDATE device_block_state SET paused_until = NULL, last_block_at = NULL`)
		w.hangs(w.block("d1"))
		if got := tell(); got != n+1 {
			t.Errorf("after harm %d, %d alerts", n+1, got)
		}
		w.step(time.Hour)
		w.looksAt("d1", usualTwo)
	}
	w.step(3 * day)
	if got := tell(); got != 3 {
		t.Errorf("three days later, %d alerts", got)
	}
}
