//go:build integration

package results

import (
	"errors"
	"testing"
	"time"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/profile"
)

// givesBack has the worker stopped in the middle of a block, as an update or a shutdown does. It says how far it got, and gives the job back.
func (w *world) givesBack(j *enrichv1.Job, coveredTo uint32, open ports) {
	w.t.Helper()
	w.step(time.Minute)
	res := w.blockResult(j, cutShort, coveredTo, open, nil, false, false, false, false)
	res.GivenBack, res.Delivery = true, 1
	w.apply(res)
}

// doneAgain is the second delivery of a job: the usual scan once more, and never the block.
func (w *world) doneAgain(j *enrichv1.Job) {
	w.t.Helper()
	w.step(time.Minute)
	if !j.GetBlock().GetOnly() {
		again := w.found(j, 0, complete, usualTwo, nil, nil)
		again.Delivery = 2
		w.apply(again)
	}
	none := w.blockResult(j, refused, 0, nil, nil, false, false, false, false)
	none.Targets, none.Delivery = nil, 2
	w.apply(none)
	if n := w.one(`SELECT count(*) FROM enrichment_jobs WHERE finished_at IS NULL`); n != "0" {
		w.t.Errorf("%s jobs are still underway after the second delivery", n)
	}
}

// starts says which block a job has, and where it begins.
func (w *world) starts(j *enrichv1.Job, number, port uint32) {
	w.t.Helper()
	if b := j.GetBlock(); b == nil || b.GetNumber() != number || b.GetStartPort() != port {
		w.t.Fatalf("the job has the block %v, want number %d from port %d on", b, number, port)
	}
}

// A computer that drops most connections takes 20 minutes for a block, and its worker gets an update in the middle of that. What it had finished by
// then counts, with what it found, and the next block goes on after it.
func TestIntegrationBlocksWhatIsGivenBackCounts(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.step(day)
	j := w.block("d1")
	w.starts(j, 0, 1)
	w.givesBack(j, 5039, ports{4000: {Protocol: "http"}})
	if n := w.one(`SELECT count(*) FROM enrichment_jobs WHERE finished_at IS NULL`); n != "1" {
		t.Errorf("%s jobs are underway, want one: somebody is about to do its usual scan again", n)
	}
	if n := w.progress("d1").TriedPorts; n != 5039 {
		t.Errorf("%d ports count as tried, want 5039", n)
	}
	w.doneAgain(j)
	w.want("what's known of it", `SELECT port || ' ' || protocol FROM active_services WHERE port = 4000`, "4000 http")
	w.want("whether somebody has to worry about it", `SELECT unanswered::text FROM device_block_state WHERE device_id = 'd1'`, "false")

	w.step(day)
	j = w.block("d1")
	w.starts(j, 0, 5040)
	w.givesBack(j, 6000, nil)
	w.doneAgain(j)
	w.step(day)
	j = w.block("d1")
	w.starts(j, 0, 6001)
	w.goesWell(j)
	if n := w.progress("d1").TriedPorts; n != 9362 {
		t.Errorf("%d ports count as tried after the first block, want 9362", n)
	}
	w.step(day)
	w.starts(w.block("d1"), 1, 9363)
}

// A worker that says it got to a port that the job didn't have is refused altogether. What had counted before still does.
func TestIntegrationBlocksGivenBackIsNeverMoreThanItHad(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.step(day)
	j := w.block("d1")
	w.givesBack(j, 5039, nil)
	w.doneAgain(j)
	for _, says := range []uint32{100, 9363, 65535} {
		w.step(day)
		j := w.block("d1")
		w.starts(j, 0, 5040)
		w.step(time.Minute)
		res := w.blockResult(j, cutShort, 0, nil, nil, false, false, false, false)
		res.GivenBack, res.Delivery, res.BlockCoveredTo = true, 1, says
		if r, ok := errors.AsType[*refusal](w.r.apply(t.Context(), res, w.now)); !ok || r.reason != notAskedFor {
			t.Errorf("covered to %d: it was refused as %v", says, r)
		}
		if n := w.progress("d1").TriedPorts; n != 5039 {
			t.Errorf("covered to %d: %d ports count as tried, want 5039 as before", says, n)
		}
		w.doneAgain(j)
	}
}

// With a round by hand, the next block comes right after that, and no usual scan has to find the device well first.
func TestIntegrationBlocksARoundGoesOnAfterWhatIsGivenBack(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, false)
	w.comes("d1", home, usualTwo)
	if err := w.everyPort("d1"); err != nil {
		t.Fatal(err)
	}
	next := func() *enrichv1.Job {
		t.Helper()
		jobs := w.issue()
		if len(jobs) != 1 {
			t.Fatalf("%d jobs, want the next block", len(jobs))
		}
		return jobs[0]
	}
	j := next()
	w.starts(j, 0, 1)
	w.givesBack(j, 5039, nil)
	if jobs := w.issue(); len(jobs) > 0 {
		t.Fatalf("another job before the second delivery of the first one is over: %v", jobs)
	}
	w.doneAgain(j)
	j = next()
	w.starts(j, 0, 5040)

	// If it has finished nothing, that's one of the round's tries, and the next one waits.
	w.givesBack(j, 0, nil)
	w.doneAgain(j)
	if jobs := w.issue(); len(jobs) > 0 {
		t.Fatalf("the same ports again right away: %v", jobs)
	}
	w.step(roundRetry)
	w.starts(next(), 0, 5040)
}

// A device whose block is cut off again and again at the same place goes on with its other blocks after three times, and tries this one again after them.
func TestIntegrationBlocksOneThatGetsNowhereWaits(t *testing.T) {
	t.Parallel()
	for name, cut := range map[string]func(w *world, j *enrichv1.Job){
		"given back before the first ports were finished": func(w *world, j *enrichv1.Job) { w.givesBack(j, 0, nil); w.doneAgain(j) },
		"the worker dies without a word":                  func(w *world, j *enrichv1.Job) { w.doneAgain(j) },
		"out of time": func(w *world, j *enrichv1.Job) {
			w.step(time.Minute)
			w.apply(w.blockResult(j, cutShort, 0, nil, nil, false, false, false, false))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := blocksWorld(t, true)
			w.comes("d1", home, usualTwo)
			tomorrow := func() *enrichv1.Job {
				t.Helper()
				w.step(day)
				return w.block("d1")
			}
			for range 2 {
				j := tomorrow()
				w.starts(j, 0, 1)
				cut(w, j)
			}
			j := tomorrow()
			w.starts(j, 0, 1)
			w.givesBack(j, 500, nil) // it has got further, so it isn't the same place any more
			w.doneAgain(j)
			for range fruitlessTries {
				j := tomorrow()
				w.starts(j, 0, 501)
				cut(w, j)
			}
			for n := 1; n < profile.BlockCount; n++ {
				first, _ := profile.BlockBounds(n)
				j := tomorrow()
				w.starts(j, uint32(n), uint32(first))
				w.goesWell(j)
			}
			j = tomorrow()
			w.starts(j, 0, 501) // its turn, and after one more time, it's the others' again
			cut(w, j)
			first, _ := profile.BlockBounds(1)
			j = tomorrow()
			w.starts(j, 1, uint32(first))
			w.goesWell(j)
			if st := w.progress("d1"); st.Complete || st.TriedPorts != 65535-9362+500 {
				t.Errorf("complete: %v, %d ports tried", st.Complete, st.TriedPorts)
			}
		})
	}
}

// refusedAltogether is a second delivery that comes too late: the worker refuses the whole job, and says nothing of its block.
func (w *world) refusedAltogether(j *enrichv1.Job) {
	w.t.Helper()
	res := w.found(j, 0, refused, nil, nil, nil)
	res.Targets, res.Looks, res.Delivery = nil, &enrichv1.Looks{}, 2
	w.apply(res)
}

const (
	underwayNow = `SELECT count(*)::text FROM enrichment_jobs WHERE finished_at IS NULL`
	worry       = `SELECT unanswered::text FROM device_block_state WHERE device_id = 'd1'`
	triesInVain = `SELECT fruitless::text FROM block_coverage WHERE device_id = 'd1' AND block_number = 0`
	roundsTries = `SELECT round_tries::text FROM device_block_state WHERE device_id = 'd1'`
)

// A result of an earlier job comes after a later one has begun with the block anew. It says nothing about how far that one is.
func TestIntegrationBlocksALateResultMovesNothingOn(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.step(day)
	first := w.block("d1")
	w.step(time.Minute)
	late := w.blockResult(first, cutShort, 5039, nil, nil, false, false, false, false)
	late.GivenBack, late.Delivery = true, 1
	w.doneAgain(first)
	w.step(day)
	j := w.block("d1")
	w.starts(j, 0, 1)
	w.givesBack(j, 500, nil)
	w.doneAgain(j)
	w.apply(late)
	if n := w.progress("d1").TriedPorts; n != 500 {
		t.Errorf("%d ports count as tried, want the 500 of the later one", n)
	}
	w.step(day)
	w.starts(w.block("d1"), 0, 501)
}

// The second delivery comes more than an hour after the job was issued, or somebody has cancelled it. Then the worker refuses all of it, and the
// block is over with that.
func TestIntegrationBlocksASecondDeliveryThatsTooLate(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		back, cancel bool
		tried        int
		worry        string
		vain         string
	}{
		"given back":                {back: true, tried: 5039, worry: "false", vain: "0"},
		"the worker died":           {worry: "true", vain: "1"},
		"given back, and cancelled": {back: true, cancel: true, tried: 5039, worry: "false", vain: "0"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := blocksWorld(t, true)
			w.comes("d1", home, usualTwo)
			w.step(day)
			j := w.block("d1")
			if c.back {
				w.givesBack(j, 5039, nil)
			}
			w.step(2 * time.Hour)
			if c.cancel && !w.cancel("d1") {
				t.Fatal("there's nothing to cancel")
			}
			w.want("before", underwayNow, "1")
			w.refusedAltogether(j)
			w.want("what's still underway", underwayNow, "0")
			w.want("whether somebody has to worry about it", worry, c.worry)
			w.want("the tries without any gain", triesInVain, c.vain)
			w.step(time.Minute)
			w.refusedAltogether(j) // the same once more changes nothing
			w.want("the tries without any gain, after that", triesInVain, c.vain)
			if n := w.progress("d1").TriedPorts; n != c.tried {
				t.Errorf("%d ports count as tried, want %d", n, c.tried)
			}
			w.step(day)
			w.starts(w.block("d1"), 0, uint32(c.tried)+1)
		})
	}
}

// What the first delivery said can arrive in pieces, and after what the second one says.
func TestIntegrationBlocksGivenBackInAnyOrder(t *testing.T) {
	t.Parallel()
	begin := func(t *testing.T) (*world, *enrichv1.Job) {
		t.Helper()
		w := blocksWorld(t, true)
		w.comes("d1", home, usualTwo)
		w.step(day)
		return w, w.block("d1")
	}
	t.Run("only its end is there", func(t *testing.T) {
		t.Parallel()
		w, j := begin(t)
		w.step(time.Minute)
		found := w.blockResult(j, more, 5039, ports{4000: {Protocol: "http"}}, nil, false, false, false, false)
		end := w.blockResult(j, cutShort, 5039, nil, nil, false, false, false, false)
		end.Targets, end.Part, end.GivenBack = nil, 1, true
		found.Delivery, end.Delivery = 1, 1
		w.apply(end)
		w.doneAgain(j)
		w.want("whether somebody has to worry about it", worry, "true") // nobody knows what the rest would say
		w.want("the tries without any gain", triesInVain, "1")
		w.apply(found)
		w.want("the tries without any gain, once all of it is there", triesInVain, "0")
		if n := w.progress("d1").TriedPorts; n != 5039 {
			t.Errorf("%d ports count as tried, want 5039", n)
		}
	})
	for name, order := range map[string]func(w *world, j *enrichv1.Job){
		"in order": func(w *world, j *enrichv1.Job) { w.givesBack(j, 0, nil); w.doneAgain(j) },
		"the second delivery first": func(w *world, j *enrichv1.Job) {
			w.doneAgain(j)
			w.givesBack(j, 0, nil)
		},
	} {
		t.Run("one try counts once, "+name, func(t *testing.T) {
			t.Parallel()
			w, j := begin(t)
			order(w, j)
			w.want("the tries without any gain", triesInVain, "1")
		})
	}
}

// With a round by hand, what was given back decides how it goes on, as if the block had ended there.
func TestIntegrationBlocksRoundsAndWhatIsGivenBack(t *testing.T) {
	t.Parallel()
	begin := func(t *testing.T) (w *world, next func() *enrichv1.Job) {
		t.Helper()
		w = blocksWorld(t, false)
		w.comes("d1", home, usualTwo)
		if err := w.everyPort("d1"); err != nil {
			t.Fatal(err)
		}
		return w, func() *enrichv1.Job {
			t.Helper()
			jobs := w.issue()
			if len(jobs) != 1 || jobs[0].GetBlock() == nil {
				t.Fatalf("the round doesn't go on: %v", jobs)
			}
			return jobs[0]
		}
	}
	t.Run("nothing finished", func(t *testing.T) {
		t.Parallel()
		w, next := begin(t)
		for n := range roundTries {
			if !w.progress("d1").ManualRunning {
				t.Fatalf("the round is over after %d tries", n)
			}
			j := next()
			w.givesBack(j, 0, nil)
			w.doneAgain(j)
			w.step(roundRetry)
		}
		if w.progress("d1").ManualRunning {
			t.Errorf("the round goes on after %d tries without any gain", roundTries)
		}
	})
	t.Run("only an eye can tell", func(t *testing.T) {
		t.Parallel()
		w, next := begin(t)
		for range roundTries {
			j := next()
			w.step(time.Minute)
			res := w.blockResult(j, cutShort, 0, nil, nil, false, false, false, false)
			res.GivenBack, res.Delivery, res.BlockTriedTo = true, 1, 250
			w.apply(res)
			w.doneAgain(j)
			w.step(eyeWait)
		}
		if !w.progress("d1").ManualRunning {
			t.Errorf("the round is over before an eye has had the time to see the device")
		}
	})
	t.Run("something takes every connection", func(t *testing.T) {
		t.Parallel()
		w, next := begin(t)
		j := next()
		w.step(time.Minute)
		res := w.blockResult(j, cutShort, 0, nil, nil, false, true, false, false)
		res.GivenBack, res.Delivery = true, 1
		w.apply(res)
		w.doneAgain(j)
		if w.progress("d1").ManualRunning {
			t.Error("the round goes on")
		}
	})
	t.Run("the second delivery is refused twice", func(t *testing.T) {
		t.Parallel()
		w, next := begin(t)
		j := next()
		w.givesBack(j, 0, nil)
		w.doneAgain(j)
		w.want("the round's tries", roundsTries, "1")
		w.doneAgain(j)
		w.want("the round's tries, after the same once more", roundsTries, "1")
	})
}

// An older version doesn't know of tries without any gain, and leaves the number as it is when it gets to the block's end. After that, it's from the start.
func TestIntegrationBlocksTriesFromBeforeCountNoMore(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	for range fruitlessTries {
		w.step(day)
		j := w.block("d1")
		w.givesBack(j, 0, nil)
		w.doneAgain(j)
	}
	w.step(day)
	w.exec(`UPDATE block_coverage SET covered_to = 9362, began_at = $1, covered_at = $1, ips = ARRAY[$2::inet], full_at = $1, full_began_at = $1, full_ips = ARRAY[$2::inet] WHERE block_number = 0`, w.now, home)
	for n := 1; n < profile.BlockCount; n++ {
		w.step(day)
		j := w.block("d1")
		if j.GetBlock().GetNumber() != uint32(n) {
			t.Fatalf("block %d instead of %d", j.GetBlock().GetNumber(), n)
		}
		w.goesWell(j)
	}
	w.step(day)
	j := w.block("d1")
	w.starts(j, 0, 1)
	w.givesBack(j, 0, nil)
	w.doneAgain(j)
	w.want("the tries without any gain", triesInVain, "1")
}

// A device keeps how often a block got nowhere when it turns out to be part of another one, and when that's taken back.
func TestIntegrationBlocksTriesGoAlongWithAMerge(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	for range fruitlessTries {
		w.step(day)
		j := w.block("d1")
		w.givesBack(j, 0, nil)
		w.doneAgain(j)
	}
	next := func(device string) (n int) {
		t.Helper()
		have, err := loadCoverage(t.Context(), w.pool, "acme", "lan", device)
		if err != nil {
			t.Fatal(err)
		}
		n, _ = nextDaily(have)
		return n
	}
	w.device("whole")
	if n := next("whole"); n != 0 {
		t.Errorf("another device begins with block %d", n)
	}
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'd1', 'whole', $1)`, w.now)
	if n := next("whole"); n != 1 {
		t.Errorf("as part of another one, it goes on with block %d, want 1", n)
	}
	w.exec(`DELETE FROM device_aliases`)
	if a, b := next("d1"), next("whole"); a != 1 || b != 0 {
		t.Errorf("after that's taken back, they go on with blocks %d and %d, want 1 and 0", a, b)
	}
}

// What's found and what's closed in a part that was given back is taken in as in one that got to its end.
func TestIntegrationBlocksWhatIsGivenBackIsAsGoodAsTheRest(t *testing.T) {
	t.Parallel()
	const state = `SELECT 'open ' || port FROM active_services WHERE port IN (4000, 4500) UNION SELECT 'ended ' || port || ' ' || end_reason FROM active_service_history WHERE port IN (4000, 4500)
		UNION SELECT 'in doubt ' || port FROM doubted_closings WHERE port IN (4000, 4500) UNION SELECT 'turned up ' || port FROM round_finds ORDER BY 1`
	is := map[bool]string{}
	for _, back := range []bool{false, true} {
		w := blocksWorld(t, true)
		w.comes("d1", home, usualTwo)
		w.step(day)
		j := w.block("d1")
		w.step(time.Minute)
		w.apply(w.blockResult(j, complete, 9362, ports{4000: {Protocol: "http"}}, nil, false, false, false, false))
		w.roundNews()
		for range profile.BlockCount - 1 {
			w.step(day)
			w.goesWell(w.block("d1"))
		}
		w.step(day)
		j = w.block("d1")
		w.step(time.Minute)
		res := w.blockResult(j, complete, 9362, ports{4500: {Protocol: "http"}}, []uint16{4000}, false, false, false, false)
		if back {
			res = w.blockResult(j, cutShort, 5039, ports{4500: {Protocol: "http"}}, []uint16{4000}, false, false, false, false)
			res.GivenBack, res.Delivery = true, 1
		}
		w.apply(res)
		if back {
			w.doneAgain(j)
		}
		w.roundNews()
		is[back] = w.one(`SELECT string_agg(x, ', ') FROM (` + state + `) AS s (x)`)
	}
	if is[false] != is[true] || is[true] == "open 4000, open 4500, turned up 4000, turned up 4500" {
		t.Errorf("given back, it's %q, and otherwise %q", is[true], is[false])
	}
}
