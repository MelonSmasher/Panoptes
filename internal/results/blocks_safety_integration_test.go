//go:build integration

package results

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/enrich/profile"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// nothingOfBlocks fails if anything is written about blocks.
func (w *world) nothingOfBlocks(when string) {
	w.t.Helper()
	for _, table := range []string{"device_block_state", "block_coverage", "block_harm_events", "block_stops"} {
		if n := w.one(`SELECT count(*) FROM ` + table); n != "0" {
			w.t.Errorf("%s, %s has %s lines", when, table, n)
		}
	}
}

// stops is an ordinary scan during which the device stops answering.
func (w *world) stops(ctx context.Context, j *enrichv1.Job) {
	w.t.Helper()
	res := w.found(j, 0, cutShort, usualTwo, nil, nil)
	res.Targets[0].StoppedAnswering = true
	if err := w.r.apply(ctx, res, w.now); err != nil {
		w.t.Fatal(err)
	}
}

// The switch is off, and a device stops answering during three ordinary scans.
func TestIntegrationBlocksOffWritesNothingAfterThreeStops(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.comes("d1", home, usualTwo)
	for range stoppedLooksLimit + 1 {
		w.step(day)
		w.stops(t.Context(), w.askAlone("d1", "lan"))
	}
	w.nothingOfBlocks("switched off")
}

// Somebody had it on, and went back to a version that doesn't have it yet. Its line in the database still says that it's on.
func TestIntegrationBlocksOffInThisVersion(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	ctx := context.WithValue(t.Context(), notInThisVersion{}, true)
	w.newcomer("d1", home)
	for n := range stoppedLooksLimit + 2 {
		w.step(day)
		w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) VALUES ('acme', 'd1', 'lan', $1, 'scheduled')
			ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE SET due_at = $1`, w.now)
		if err := w.r.issue(ctx); err != nil {
			t.Fatal(err)
		}
		var b []byte
		if err := w.pool.QueryRow(ctx, `DELETE FROM outbox WHERE subject LIKE 'enrich.%' RETURNING payload`).Scan(&b); err != nil {
			t.Fatal(err)
		}
		j := &enrichv1.Job{}
		if err := proto.Unmarshal(b, j); err != nil {
			t.Fatal(err)
		}
		if j.GetBlock() != nil || triesReadOnly(j) {
			t.Fatalf("scan %d is one for blocks", n)
		}
		if n < 2 {
			if err := w.r.apply(ctx, w.found(j, 0, complete, usualTwo, nil, nil), w.now); err != nil {
				t.Fatal(err)
			}
			continue
		}
		w.stops(ctx, j)
	}
	if err := pgx.BeginFunc(ctx, dbtest.AppOf(w.pool), func(tx pgx.Tx) error { return RequestAllPorts(ctx, tx, "acme", "d1", w.now) }); err == nil {
		t.Error("somebody can ask for every port")
	}
	if st, err := BlockProgress(ctx, w.pool, "acme", "d1", "lan", w.now); err != nil || st.Enabled {
		t.Errorf("the page says that it's on (%v)", err)
	}
	w.nothingOfBlocks("not in this version")
}

// A job that was issued while it was on ends after somebody has switched it off.
func TestIntegrationBlocksSwitchedOffMeanwhile(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.newcomer("d1", home)
	j := w.askAlone("d1", "lan")
	w.exec(`UPDATE organizations SET whole_blocks = false`)
	w.apply(w.found(j, 0, complete, usualTwo, nil, nil))
	w.nothingOfBlocks("switched off meanwhile")
}

// One device has been harmed, and two more are at the same moment. Neither sees the other one, unless they take turns.
func TestIntegrationBlocksTwoHarmsAtOnce(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	var jobs []*enrichv1.Job
	for _, d := range [][2]string{{"d1", "192.0.2.11"}, {"d2", "192.0.2.12"}, {"d3", "192.0.2.13"}} {
		w.comes(d[0], d[1], usualTwo)
	}
	w.step(day)
	for _, id := range []string{"d1", "d2", "d3"} {
		jobs = append(jobs, w.block(id))
	}
	w.hangs(jobs[0])
	// Whoever has noted its harm waits here, right before it counts.
	owner, err := pgx.Connect(t.Context(), w.ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(context.WithoutCancel(t.Context())) }()
	for _, sql := range []string{
		`CREATE FUNCTION public.wait_here() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock_shared(4711); RETURN NULL; END $$`,
		`GRANT EXECUTE ON FUNCTION public.wait_here TO PUBLIC`,
		`CREATE TRIGGER wait_here AFTER INSERT ON public.block_harm_events FOR EACH ROW EXECUTE FUNCTION public.wait_here()`,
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
	for _, j := range jobs[1:] {
		res := w.blockResult(j, cutShort, 0, nil, nil, true, false, false, false)
		res.RunId = db.NewID()
		go func() { done <- w.r.apply(t.Context(), res, w.now) }()
	}
	for range 500 {
		if w.one(`SELECT count(*) FROM pg_locks WHERE NOT granted AND locktype = 'advisory'`) == "2" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := gate.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if n := w.one(`SELECT count(*) FROM block_stops WHERE cidr = '192.0.2.0/24'`); n == "0" {
		t.Error("three devices within a minute, and the range goes on")
	}
}

// A part says that something went wrong, and another one never comes.
func TestIntegrationBlocksHarmDoesntWaitForTheRest(t *testing.T) {
	t.Parallel()
	first := func(w *world, j *enrichv1.Job, change func(*enrichv1.Result)) {
		res := w.blockResult(j, more, 0, nil, nil, false, false, false, false)
		change(res.Result)
		w.apply(res)
		w.step(time.Minute)
		// The last one is there, and says that there was one in between.
		end := w.blockResult(j, cutShort, 0, nil, nil, false, false, false, false)
		end.RunId, end.Part, end.Targets = res.RunId, 2, nil
		w.apply(end)
	}
	t.Run("it stopped answering", func(t *testing.T) {
		t.Parallel()
		w := blocksWorld(t, true)
		w.comes("d1", home, usualTwo)
		w.step(day)
		first(w, w.block("d1"), func(r *enrichv1.Result) { r.Targets[0].StoppedAnswering = true })
		if n := w.one(`SELECT harm_count FROM device_block_state WHERE device_id = 'd1'`); n != "1" {
			t.Errorf("harm %s, want 1", n)
		}
		if st := w.progress("d1"); st.TriedPorts != 0 || st.WhyNot != BlockWhyPaused {
			t.Errorf("%+v", st)
		}
	})
	t.Run("a machine's port", func(t *testing.T) {
		t.Parallel()
		w := blocksWorld(t, true)
		w.comes("d1", home, usualTwo)
		w.step(day)
		first(w, w.block("d1"), func(r *enrichv1.Result) { r.BlockEndedByPort = 502 })
		if why := w.whyNot("d1"); why != BlockWhyMachine {
			t.Errorf("%q", why)
		}
	})
	t.Run("an ordinary scan", func(t *testing.T) {
		t.Parallel()
		w := blocksWorld(t, false)
		w.comes("d1", home, usualTwo)
		w.step(time.Hour)
		res := w.found(w.askAlone("d1", "lan"), 0, more, usualTwo, nil, nil)
		res.Targets[0].StoppedAnswering = true
		w.apply(res)
		if at := w.one(`SELECT scanned_at FROM device_block_state WHERE device_id = 'd1'`); at != "none" {
			t.Error("it counts as well, by the scan before")
		}
	})
}

// An eye has vouched for a whole block, and the next round has only begun. The old one is still unchecked.
func TestIntegrationBlocksCoverageKeepsWhatItRestsOn(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.step(day)
	j := w.block("d1")
	w.step(time.Minute)
	w.apply(w.blockResult(j, complete, j.GetBlock().GetEndPort(), nil, nil, false, false, true, false))
	whole := w.progress("d1").TriedPorts
	// The next round begins with this block, at another address.
	w.exec(`UPDATE block_coverage SET covered_at = covered_at - interval '1 minute'`)
	for n := 1; n < profile.BlockCount; n++ {
		_, last := profile.BlockBounds(n)
		w.exec(`INSERT INTO block_coverage (org_id, device_id, address_space_id, block_number, covered_to, covered_at, began_at) VALUES ('acme', 'd1', 'lan', $1, $2, $3, $3)`, n, last, w.now)
	}
	w.step(day)
	w.unbind("lan", home)
	w.bind("d1", "lan", "192.0.2.77")
	w.looksAt("d1", usualTwo)
	w.step(day)
	j = w.block("d1")
	if j.GetBlock().GetNumber() != 0 || j.GetBlock().GetStartPort() != 1 {
		t.Fatalf("the next round doesn't begin at port 1: %v", j.GetBlock())
	}
	w.step(time.Minute)
	w.apply(w.blockResult(j, cutShort, 500, nil, nil, false, false, false, false))
	if st := w.progress("d1"); !st.Complete || !st.Unchecked {
		t.Errorf("500 ports of the next round, and the whole block counts as checked: %+v", st)
	}
	// It turns out that the first address was another machine's.
	w.device("d2")
	w.exec(`UPDATE bindings SET device_id = 'd2' WHERE ip = $1`, home)
	w.exec(`UPDATE device_block_state SET round_ended_at = $1`, w.now)
	st := w.progress("d1")
	if want := 65535 - whole + 500; st.Complete || st.TriedPorts != want {
		t.Errorf("%d ports count, want %d: what was tried at the other machine doesn't", st.TriedPorts, want)
	}
	if !st.LastRoundEnded.IsZero() {
		t.Error("a round has ended that doesn't count any more")
	}
}

// Somebody deletes a device between the two halves of the upkeep.
func TestIntegrationBlocksUpkeepOfADeletedDevice(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	for i, id := range []string{"d1", "d2"} {
		w.comes(id, []string{home, "192.0.2.11"}[i], usualTwo)
		w.exec(`INSERT INTO block_coverage (org_id, device_id, address_space_id, block_number, waiting_from, waiting_to, waiting_at, waiting_ip) VALUES ('acme', $1, 'lan', 0, 1, 250, $2, $3)`, id, w.now, home)
	}
	gate, err := w.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gate.Rollback(t.Context()) }()
	if _, err := gate.Exec(t.Context(), `SELECT FROM device_block_state WHERE device_id = 'd1' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- w.r.eyesAnswered(t.Context(), w.now) }()
	for range 500 { // until it has its list, and waits for the first one
		if w.one(`SELECT count(*) FROM pg_locks WHERE NOT granted`) != "0" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	w.exec(`INSERT INTO deleted_devices (org_id, device_id, version, how, deleted_at) VALUES ('acme', 'd2', 99, 'hand', now())`)
	rows, _ := w.pool.Query(t.Context(), `SELECT format('DELETE FROM %I WHERE %I = %L', r.relname, a.attname, 'd2') FROM pg_constraint c JOIN pg_class r ON r.oid = c.conrelid
		JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[2] WHERE c.contype = 'f' AND c.confrelid = 'public.devices'::regclass AND NOT r.relispartition`)
	leftovers, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"bindings", "block_coverage", "device_block_state", "devices"} {
		leftovers = append(leftovers, `DELETE FROM `+table+` WHERE device_id = 'd2'`)
	}
	for _, sql := range leftovers {
		w.exec(sql)
	}
	if err := gate.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := w.one(`SELECT count(*) FROM device_block_state WHERE device_id = 'd2'`); n != "0" {
		t.Error("the deleted device is back")
	}
}

// Allowed again, and off again before anybody has looked. That's news.
func TestIntegrationBlocksOffAgainIsNews(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	off := `UPDATE device_block_state SET blocked_off = true, blocked_reason = 'harm_suspected'`
	w.exec(off)
	if n := w.offAlerts(); n != 1 {
		t.Fatalf("%d alerts", n)
	}
	if err := pgx.BeginFunc(t.Context(), dbtest.AppOf(w.pool), func(tx pgx.Tx) error { return AllowAllPorts(t.Context(), tx, "acme", "d1") }); err != nil {
		t.Fatal(err)
	}
	w.exec(off)
	if n := w.offAlerts(); n != 2 {
		t.Errorf("off, allowed, off again: %d alerts, want 2", n)
	}
}

// What was found, what did harm and which networks were stopped is forgotten after 90 days.
func TestIntegrationBlocksOldThingsGo(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	for i, age := range []time.Duration{89 * day, 91 * day} {
		at, id := w.now.Add(-age), []string{"young", "old"}[i]
		w.exec(`INSERT INTO block_harm_events (org_id, event_id, address_space_id, worker_id, device_id, occurred_at) VALUES ('acme', $1, 'lan', 'w1', 'd1', $2)`, id, at)
		w.exec(`INSERT INTO block_stops (org_id, stop_id, address_space_id, reason, created_at, until_at) VALUES ('acme', $1, 'lan', 'x', $2, $2)`, id, at)
		w.exec(`INSERT INTO round_finds (org_id, job_id, address_space_id, ip, port, device_id, found_at, ended_at) VALUES ('acme', $1, 'lan', $2, 80, 'd1', $3, $3)`, id, home, at)
	}
	w.clean()
	for _, sql := range []string{`SELECT string_agg(event_id, ' ') FROM block_harm_events`, `SELECT string_agg(stop_id, ' ') FROM block_stops`, `SELECT string_agg(job_id, ' ') FROM round_finds`} {
		if got := w.one(sql); !slices.Equal([]string{got}, []string{"young"}) {
			t.Errorf("%s: %s", sql, got)
		}
	}
}

// In a small network, three devices are harmed over a day, and not within an hour.
func TestIntegrationBlocksThreeHarmsInADay(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	for i, id := range []string{"d1", "d2", "d3"} {
		w.comes(id, []string{"192.0.2.11", "192.0.2.12", "192.0.2.13"}[i], usualTwo)
	}
	w.step(day)
	for _, id := range []string{"d1", "d2", "d3"} {
		w.hangs(w.block(id))
		w.step(8 * time.Hour)
	}
	if n := w.one(`SELECT count(*) FROM block_stops WHERE cidr = '192.0.2.0/24'`); n == "0" {
		t.Error("the range goes on")
	}
}

// Somebody cancels, and the first phase ends before the worker has heard of that. It still has to hear of it.
func TestIntegrationBlocksCancelReachesTheBlock(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.step(day)
	j := w.askAlone("d1", "lan")
	if j.GetBlock() == nil || !w.cancel("d1") {
		t.Fatal("there's nothing to cancel")
	}
	w.apply(w.found(j, 0, complete, usualTwo, nil, nil))
	hears := func() string {
		w.exec(`UPDATE enrichment_jobs SET lost_at = now() + interval '1 hour'`) // that function goes by the database's clock
		return w.one(`SELECT string_agg(job_id, ' ') FROM cancelled_jobs('U' || repeat('A', 55))`)
	}
	if got := hears(); got != j.GetJobId() {
		t.Errorf("the worker hears of %q", got)
	}
	if err := w.request("d1"); err != nil {
		t.Fatal(err)
	}
	w.step(time.Minute)
	for _, next := range w.issue() {
		if next.GetBlock() != nil {
			t.Error("a second block, while the first one may still be running")
		}
	}
	w.apply(w.blockResult(j, cutShort, 0, nil, nil, false, false, false, false))
	if got := hears(); got != "none" {
		t.Errorf("after its end, the worker still hears of %q", got)
	}
}

// One silent scan excuses one hang, and not each of them for a week.
func TestIntegrationBlocksOneSilenceExcusesOneHang(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("plug", home, usualTwo)
	w.step(day)
	w.looksAt("plug", nil) // somebody has pulled it out
	w.step(day)
	w.looksAt("plug", usualTwo)
	for i, want := range []string{"0", "1"} {
		w.step(day)
		w.hangs(w.block("plug"))
		if n := w.one(`SELECT harm_count FROM device_block_state WHERE device_id = 'plug'`); n != want {
			t.Errorf("hang %d: harm %s, want %s", i+1, n, want)
		}
		w.step(day)
		w.looksAt("plug", usualTwo)
	}
}

// After harm, everything is refused in the device's name. Nobody knows that it's well, and there's no block.
func TestIntegrationBlocksARefusalIsNoSignOfLife(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.step(day)
	w.hangs(w.block("d1"))
	w.step(2 * day)
	w.apply(w.found(w.askAlone("d1", "lan"), 0, complete, nil, []uint16{22, 80}, nil))
	if n := w.one(`SELECT harm_unanswered FROM device_block_state WHERE device_id = 'd1'`); n != "true" {
		t.Error("the device counts as well again")
	}
	w.step(day)
	if j := w.askAlone("d1", "lan"); j.GetBlock() != nil {
		t.Error("a block for a device that refuses everything")
	}
}

// The ban begins with the first phase. So the worker does no block, and says so, and the job is over with that.
func TestIntegrationBlocksNoneAfterAFirstPhaseThatWasRefused(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.step(day)
	j := w.askAlone("d1", "lan")
	if j.GetBlock() == nil {
		t.Fatal("no block")
	}
	w.apply(w.found(j, 0, complete, nil, []uint16{22, 80}, nil))
	none := w.blockResult(j, refused, 0, nil, nil, false, false, false, false)
	none.Targets = nil
	w.apply(none)
	if n := w.one(`SELECT count(*) FROM enrichment_jobs WHERE finished_at IS NULL`); n != "0" {
		t.Error("it waits for a block")
	}
}

// People were told that the worker is shut out. Then it tries nobody on every port.
func TestIntegrationBlocksNoneFromAWorkerThatsShutOut(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.step(day)
	w.exec(`UPDATE workers SET shut_out_told = true WHERE worker_id = 'w1'`)
	if j := w.askAlone("d1", "lan"); j.GetBlock() != nil {
		t.Error("a block")
	}
}

// A trial with some devices.
func TestIntegrationBlocksOnlyForSome(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.comes("d2", "192.0.2.11", usualTwo)
	ctx := context.WithValue(t.Context(), onlyThese{}, []string{"d1"})
	w.agreed("d1")
	for id, want := range map[string]BlockWhy{"d1": BlockWhyNone, "d2": "not_in_trial"} {
		st, err := BlockProgress(ctx, w.pool, "acme", identity.DeviceID(id), "lan", w.now)
		if err != nil || st.WhyNot != want {
			t.Errorf("%s: %q, want %q (%v)", id, st.WhyNot, want, err)
		}
		err = pgx.BeginFunc(ctx, dbtest.AppOf(w.pool), func(tx pgx.Tx) error { return RequestAllPorts(ctx, tx, "acme", identity.DeviceID(id), w.now) })
		if (err == nil) != (want == BlockWhyNone) {
			t.Errorf("%s, by hand: %v", id, err)
		}
	}
}
