//go:build integration

package results

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/profile"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// Each of these is an order of ordinary events that got around a rule which protects devices, or that made what the
// page says untrue. The names in the comments are those of the reviews of step 3.

var usualTwo = ports{22: ssh("9.6"), 80: {Protocol: "http"}}

// blocksWorld has whole blocks on, and a range.
func blocksWorld(t *testing.T, daily bool) *world {
	t.Helper()
	w := newWorld(t, Config{noDaily: !daily})
	w.enableWholeBlocks()
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
	w.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'e1', 'hq', 'East', 'lan')`)
	w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'r1', 'hq', 'lan', 'e1', 'attached', '192.0.2.0/24', 'eth0')`)
	return w
}

// looksAt is an ordinary scan that somebody asked for, and its result. It leaves out the block, if the job has one.
func (w *world) looksAt(device string, open ports) *enrichv1.Job {
	w.t.Helper()
	j := w.askAlone(device, "lan")
	w.apply(w.found(j, 0, complete, open, nil, nil))
	return j
}

// comes adds a device that has been scanned once.
func (w *world) comes(device, ip string, open ports) {
	w.t.Helper()
	w.newcomer(device, ip)
	w.looksAt(device, open)
}

func (w *world) everyPort(device string) error {
	return pgx.BeginFunc(w.t.Context(), dbtest.AppOf(w.pool), func(tx pgx.Tx) error {
		return RequestAllPorts(w.t.Context(), tx, "acme", identity.DeviceID(device), w.now)
	})
}

// block issues a daily job with a block, and has its first phase end well.
func (w *world) block(device string) *enrichv1.Job {
	w.t.Helper()
	j := w.looksAt(device, usualTwo)
	if j.GetBlock() == nil {
		w.t.Fatalf("%s got no block: %q", device, w.whyNot(device))
	}
	return j
}

func (w *world) whyNot(device string) BlockWhy {
	w.t.Helper()
	st, err := BlockProgress(w.t.Context(), w.pool, "acme", identity.DeviceID(device), "lan", w.now)
	if err != nil {
		w.t.Fatal(err)
	}
	return st.WhyNot
}

func (w *world) progress(device string) BlockStatus {
	w.t.Helper()
	st, err := BlockProgress(w.t.Context(), w.pool, "acme", identity.DeviceID(device), "lan", w.now)
	if err != nil {
		w.t.Fatal(err)
	}
	return st
}

// hangs is a block during which the device stops answering.
func (w *world) hangs(j *enrichv1.Job) {
	w.t.Helper()
	w.step(time.Minute)
	w.apply(w.blockResult(j, cutShort, 0, nil, nil, true, false, false, false))
}

// goesWell is a block that gets to its end.
func (w *world) goesWell(j *enrichv1.Job) {
	w.t.Helper()
	w.step(time.Minute)
	w.apply(w.blockResult(j, complete, j.GetBlock().GetEndPort(), nil, nil, false, false, false, false))
}

func (w *world) one(sql string, args ...any) (v string) {
	w.t.Helper()
	if err := w.pool.QueryRow(w.t.Context(), `SELECT coalesce((`+sql+`)::text, 'none')`, args...).Scan(&v); err != nil {
		w.t.Fatalf("%s: %v", sql, err)
	}
	return v
}

// A plug hangs, so the next ordinary scan is silent. That isn't sleep, and it switches it off.
func TestIntegrationBlocksSilenceAfterHarmIsNoSleep(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("plug", home, usualTwo)
	w.step(day)
	w.hangs(w.block("plug"))
	w.step(day)
	w.looksAt("plug", nil)
	w.step(9 * day)
	if why := w.whyNot("plug"); why != BlockWhyHarmSuspected {
		t.Errorf("a device that a block has silenced, and that's still silent at the next scan: %q, want it to be off", why)
	}
	if j := w.looksAt("plug", usualTwo); j.GetBlock() != nil {
		t.Error("somebody has switched it off and on, and it gets the next block")
	}
}

// For one that had passed for a sleeper: the silence that its first hang left must not excuse the next one.
func TestIntegrationBlocksSilenceAfterAStopExcusesNothing(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("plug", home, usualTwo)
	w.step(day)
	w.looksAt("plug", nil) // somebody had pulled it out
	w.step(day)
	w.looksAt("plug", usualTwo)
	w.step(5 * day)
	w.hangs(w.block("plug"))
	w.step(day)
	w.looksAt("plug", nil) // it hangs
	w.step(day)
	w.looksAt("plug", usualTwo)
	w.step(day)
	w.hangs(w.block("plug"))
	if n := w.one(`SELECT harm_count FROM device_block_state WHERE device_id = 'plug'`); n != "1" {
		t.Errorf("the second hang counts as harm %s times, want once", n)
	}
}

// A scan that was given back after a second is no silence.
func TestIntegrationBlocksAScanGivenBackIsNoSilence(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("plug", home, usualTwo)
	w.step(day)
	j := w.askAlone("plug", "lan")
	back := w.found(j, 0, cutShort, nil, nil, nil)
	back.GivenBack = true
	w.apply(back)
	w.apply(w.found(j, 0, complete, usualTwo, nil, nil))
	w.goesWell(j)
	w.step(day)
	w.hangs(w.block("plug"))
	if n := w.one(`SELECT harm_count FROM device_block_state WHERE device_id = 'plug'`); n != "1" {
		t.Errorf("harm %s, want 1", n)
	}
}

// One block that goes well after a harmful one takes nothing back, and it goes on at a quarter of the pace.
func TestIntegrationBlocksOneGoodBlockDoesntClearTheCount(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("plug", home, usualTwo)
	w.step(day)
	for range profile.BlockCount {
		w.goesWell(w.block("plug"))
		w.step(day)
	}
	if st := w.progress("plug"); !st.Complete {
		t.Fatalf("no round: %+v", st)
	}
	for harm := 1; harm <= 3; harm++ {
		w.hangs(w.block("plug"))
		w.step(day)
		w.looksAt("plug", usualTwo)
		if harm == 3 {
			break
		}
		w.step(8 * day)
		j := w.block("plug")
		if j.GetBlock().GetRate() != 12 {
			t.Errorf("after harm %d, a block at %d a second", harm, j.GetBlock().GetRate())
		}
		w.goesWell(j)
		w.step(day)
	}
	if why := w.whyNot("plug"); why != BlockWhyHarmSuspected {
		t.Errorf("harm, good, harm, good, harm: %q, want it to be off", why)
	}
}

// The other way: a whole round after the harm does take it back.
func TestIntegrationBlocksAGoodRoundClearsTheCount(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("plug", home, usualTwo)
	w.step(day)
	w.hangs(w.block("plug"))
	w.step(day)
	w.looksAt("plug", usualTwo)
	w.step(day)
	for range profile.BlockCount {
		w.goesWell(w.block("plug"))
		w.step(day)
	}
	if j := w.block("plug"); j.GetBlock().GetRate() != 50 {
		t.Errorf("after a whole round without harm, a block at %d a second", j.GetBlock().GetRate())
	}
}

// Somebody else is connected to the controller all the time, so its port is refused, and closes in the end. It's a controller all the same.
func TestIntegrationBlocksAMachineStaysOne(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("srv", home, usualTwo)
	w.comes("plc", "192.0.2.20", ports{502: {}, 80: {Protocol: "http"}})
	w.comes("prt", "198.51.100.20", ports{9100: {}, 80: {Protocol: "http"}})
	for range 9 { // a machine's port takes a week for that. See busyFor.
		w.step(day)
		w.apply(w.found(w.askAlone("plc", "lan"), 0, complete, ports{80: {Protocol: "http"}}, []uint16{502}, nil))
		w.apply(w.found(w.askAlone("prt", "lan"), 0, complete, ports{80: {Protocol: "http"}}, []uint16{9100}, nil))
		w.clean()
	}
	w.want("closed", `SELECT count(*) FROM active_services WHERE port IN (502, 9100)`, "0")
	for device, want := range map[string]BlockWhy{"plc": BlockWhyMachine, "prt": BlockWhyPrinter, "srv": BlockWhyRangeController} {
		if got := w.whyNot(device); got != want {
			t.Errorf("%s: %q, want %q", device, got, want)
		}
	}
}

// A port that has said that it's something else is none of a machine's, now or later.
func TestIntegrationBlocksSSHOnAMachinesPort(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("srv", home, ports{2222: ssh("9.6"), 80: {Protocol: "http"}})
	w.step(day)
	w.apply(w.found(w.askAlone("srv", "lan"), 0, complete, ports{80: {Protocol: "http"}}, []uint16{2222}, nil))
	if why := w.whyNot("srv"); why != BlockWhyNone {
		t.Errorf("an SSH server on 2222: %q", why)
	}
}

// The button for a device that nobody has scanned yet does an ordinary scan first, and that one has the ports of machines.
func TestIntegrationBlocksOnlyAfterAnOrdinaryScan(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, false)
	w.newcomer("d1", home)
	if err := w.everyPort("d1"); err != nil {
		t.Fatal(err)
	}
	jobs := w.issue()
	if len(jobs) != 1 || jobs[0].GetBlock() != nil {
		t.Fatalf("the first job for a device that nobody knows: %v", jobs)
	}
	tcp, err := contract.PortsIn(jobs[0].GetProfile().GetTcpPorts())
	if err != nil || !tcp.Has(4001) || !tcp.Has(502) {
		t.Errorf("it doesn't try all ports of machines and adapters (%v)", err)
	}
	w.apply(w.found(jobs[0], 0, complete, usualTwo, nil, nil))
	if jobs = w.issue(); len(jobs) != 1 || !jobs[0].GetBlock().GetOnly() {
		t.Errorf("then come the blocks: %v", jobs)
	}
}

// After a scan that was cut short, or during which the device stopped, there's no block.
func TestIntegrationBlocksNotAfterAScanThatWasCutShort(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*contract.Result){
		"cut short": func(r *contract.Result) { r.Outcome = cutShort },
		"stopped":   func(r *contract.Result) { r.Outcome, r.Targets[0].StoppedAnswering = cutShort, true },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := blocksWorld(t, false)
			w.comes("d1", home, usualTwo)
			w.step(day)
			res := w.found(w.askAlone("d1", "lan"), 0, complete, usualTwo, nil, nil)
			change(res)
			w.apply(res)
			w.step(time.Minute)
			_ = w.everyPort("d1")
			for _, j := range w.issue() {
				if j.GetBlock() != nil {
					t.Error("it gets a block")
				}
			}
		})
	}
}

// The first phase didn't end well, so the job is over, whatever the worker says of a block.
func TestIntegrationBlocksFirstPhaseEndsTheJob(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.step(day)
	j := w.askAlone("d1", "lan")
	if j.GetBlock() == nil {
		t.Fatal("no block")
	}
	res := w.found(j, 0, cutShort, usualTwo, nil, nil)
	res.Targets[0].StoppedAnswering = true
	w.apply(res)
	if n := w.one(`SELECT count(*) FROM enrichment_jobs WHERE finished_at IS NULL`); n != "0" {
		t.Errorf("%s jobs are underway", n)
	}
}

// A machine's port turns up in a block.
func TestIntegrationBlocksAMachinesPortInABlock(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.step(day)
	j := w.block("d1")
	res := w.blockResult(j, cutShort, 0, ports{502: {}}, nil, false, false, false, false)
	res.BlockEndedByPort = 502
	w.apply(res)
	// Even if nobody remembers the port any more.
	w.exec(`DELETE FROM active_services WHERE port = 502`)
	w.exec(`DELETE FROM active_service_history WHERE port = 502`)
	w.step(30 * day)
	if why := w.whyNot("d1"); why != BlockWhyMachine {
		t.Errorf("a device that had a controller's port in a block: %q", why)
	}
}

// The blocks ran on IPv4 or in no known range, and the last part of a run has no address.
func TestIntegrationBlocksTheRangeStopKnowsTheAddress(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		ip   string
		six  bool
		want string
	}{
		"in a range":            {"192.0.2.%d", false, "192.0.2.0/24"},
		"the job has IPv6, too": {"192.0.2.%d", true, "192.0.2.0/24"},
		"in no range":           {"198.51.100.%d", false, "198.51.100.0/24"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := blocksWorld(t, true)
			for i := range 3 {
				id := fmt.Sprintf("d%d", i)
				w.newcomer(id, fmt.Sprintf(c.ip, 30+i))
				if c.six {
					// It has had that one for longer, so it's the first of the job.
					w.bind(id, "lan", fmt.Sprintf("2001:db8:%d::1", i))
					w.exec(`UPDATE bindings SET last_observed = last_observed + interval '1 hour' WHERE family(ip) = 6`)
				}
				w.looksAt(id, usualTwo)
			}
			w.step(day)
			for i := range 3 {
				j := w.block(fmt.Sprintf("d%d", i))
				at := 0
				for n, target := range j.GetTargets() {
					if len(target.GetIp()) == 4 {
						at = n
					}
				}
				first := w.blockResult(j, enrichv1.JobOutcome_JOB_OUTCOME_UNSPECIFIED, 0, nil, nil, true, false, false, false)
				first.Targets[0].Ip, first.Targets[0].Generation = j.GetTargets()[at].GetIp(), j.GetTargets()[at].GetGeneration()
				last := w.blockResult(j, cutShort, 0, nil, nil, false, false, false, false)
				last.RunId, last.Part, last.Targets, last.BlockIp = first.RunId, 1, nil, nil
				first.BlockIp = first.Targets[0].GetIp()
				w.apply(first)
				w.apply(last)
			}
			if got := w.one(`SELECT min(cidr) FROM block_stops`); got != c.want {
				t.Errorf("stopped: %s, want %s", got, c.want)
			}
		})
	}
}

// After the last block of a manual round, or one that stopped, the device isn't underway any more.
func TestIntegrationBlocksNothingStaysUnderway(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, false)
	w.comes("d1", home, usualTwo)
	w.step(time.Hour)
	if err := w.everyPort("d1"); err != nil {
		t.Fatal(err)
	}
	w.hangs(w.issue()[0])
	if n := w.one(`SELECT count(*) FROM enrichment_schedule s WHERE ` + issued); n != "0" {
		t.Error("it seems to be underway")
	}
	w.step(time.Minute)
	if err := w.request("d1"); err != nil {
		t.Fatal(err)
	}
	if jobs := w.issue(); len(jobs) != 1 {
		t.Errorf("somebody wants a scan now, and gets %d", len(jobs))
	}
}

// A manual round is on, and somebody wants an ordinary scan. That comes next, and the round goes on after it.
func TestIntegrationBlocksScanNowDuringARound(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, false)
	w.comes("d1", home, usualTwo)
	w.step(time.Hour)
	if err := w.everyPort("d1"); err != nil {
		t.Fatal(err)
	}
	j := w.issue()[0]
	if err := w.request("d1"); err != nil {
		t.Fatal(err)
	}
	w.goesWell(j)
	jobs := w.issue()
	if len(jobs) != 1 || jobs[0].GetBlock() != nil {
		t.Fatalf("the scan that somebody asked for is lost: %v", jobs)
	}
	w.apply(w.found(jobs[0], 0, complete, usualTwo, nil, nil))
	daily := w.one(`SELECT due_at FROM enrichment_schedule`)
	for n := 1; n < profile.BlockCount; n++ {
		jobs = w.issue()
		if len(jobs) != 1 || int(jobs[0].GetBlock().GetNumber()) != n {
			t.Fatalf("block %d: %v", n, jobs)
		}
		w.goesWell(jobs[0])
	}
	if got := w.one(`SELECT due_at FROM enrichment_schedule`); got != daily {
		t.Errorf("the daily scan was due at %s, and is now at %s", daily, got)
	}
	if st := w.progress("d1"); !st.Complete || st.ManualRunning {
		t.Errorf("after the round: %+v", st)
	}
}

// No place is free for a block. So it's tried again soon, and there's no ordinary scan instead.
func TestIntegrationBlocksWaitForAPlace(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, false)
	for i := range 3 {
		w.comes(fmt.Sprintf("d%d", i), fmt.Sprintf("192.0.2.%d", 10+i), usualTwo)
	}
	w.step(time.Hour)
	w.places("w1", 4)
	for i := range 3 {
		if err := w.everyPort(fmt.Sprintf("d%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	jobs := w.issue()
	if len(jobs) != 2 || !jobs[0].GetBlock().GetOnly() || !jobs[1].GetBlock().GetOnly() {
		t.Fatalf("three want blocks, and there are two places for them: %v", jobs)
	}
	w.hangs(jobs[0])
	w.places("w1", 4)
	if jobs = w.issue(); len(jobs) != 1 || !jobs[0].GetBlock().GetOnly() {
		t.Errorf("one place is free: %v", jobs)
	}
}

// The address changes hands during the block. What came of it isn't the device's, and neither is its coverage.
func TestIntegrationBlocksNoCoverageForSomebodyElse(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.step(day)
	j := w.block("d1")
	w.step(time.Minute)
	w.device("d2")
	w.bind("d2", "lan", home)
	w.goesWell(j)
	if st := w.progress("d1"); st.TriedPorts != 0 {
		t.Errorf("%d ports count as tried", st.TriedPorts)
	}
}

// A part of the result couldn't be used, so nobody knows what was in it.
func TestIntegrationBlocksNoCoverageWithoutAPart(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.step(day)
	j := w.block("d1")
	bad := w.blockResult(j, enrichv1.JobOutcome_JOB_OUTCOME_UNSPECIFIED, j.GetBlock().GetEndPort(), nil, nil, false, false, false, false)
	end := w.blockResult(j, complete, j.GetBlock().GetEndPort(), nil, nil, false, false, false, false)
	end.RunId, end.Part = bad.RunId, 1
	if err := w.r.skip(t.Context(), bad, w.now); err != nil {
		t.Fatal(err)
	}
	w.apply(end)
	if st := w.progress("d1"); st.TriedPorts != 0 {
		t.Errorf("%d ports count as tried", st.TriedPorts)
	}
}

// A device that's off is merged into another one, or another one into it. It's off all the same, until they're two again.
func TestIntegrationBlocksOffStaysOffAfterAMerge(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("old", home, usualTwo)
	w.comes("new", "192.0.2.11", usualTwo)
	w.step(day)
	w.goesWell(w.block("new"))
	w.step(day)
	w.exec(`UPDATE device_block_state SET blocked_off = true, blocked_reason = 'harm_suspected', harm_count = 3 WHERE device_id = 'old'`)
	w.exec(`INSERT INTO device_block_state (org_id, device_id, address_space_id, blocked_off, blocked_reason, harm_count) VALUES ('acme', 'old', 'lan', true, 'harm_suspected', 3)
		ON CONFLICT (org_id, device_id, address_space_id) DO NOTHING`)
	w.exec(`INSERT INTO block_coverage (org_id, device_id, address_space_id, block_number, covered_to, covered_at, ip) VALUES ('acme', 'old', 'lan', 6, 65535, $1, $2)`, w.now, home)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'old', 'new', $1)`, w.now)
	if why := w.whyNot("new"); why != BlockWhyHarmSuspected {
		t.Errorf("merged: %q, want it to be off", why)
	}
	_, last := profile.BlockBounds(0)
	if st := w.progress("new"); st.TriedPorts != int(last)+9363 && st.TriedPorts != int(last)+9362 {
		t.Errorf("merged: %d ports, want those of both", st.TriedPorts)
	}
	w.exec(`DELETE FROM device_aliases`)
	if why := w.whyNot("new"); why != BlockWhyNone {
		t.Errorf("two again: %q", why)
	}
}

// Two machines were one device for a while. After the split, only what was tried at its own address counts.
func TestIntegrationBlocksCoverageOfTheOtherMachine(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.step(day)
	w.goesWell(w.block("d1"))
	w.step(day)
	w.device("d2")
	w.exec(`UPDATE bindings SET device_id = 'd2' WHERE device_id = 'd1'`) // it always was the other one's
	w.bind("d1", "lan", "192.0.2.77")
	if st := w.progress("d1"); st.TriedPorts != 0 {
		t.Errorf("%d ports count as tried", st.TriedPorts)
	}
}

// Coverage does follow the device to another address.
func TestIntegrationBlocksCoverageFollowsTheDevice(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.step(day)
	w.goesWell(w.block("d1"))
	w.step(time.Hour)
	w.unbind("lan", home)
	w.bind("d1", "lan", "192.0.2.77")
	if st := w.progress("d1"); st.TriedPorts == 0 {
		t.Error("it starts from nothing")
	}
}

// The button after a whole round does another whole round, and only then says that it ended.
func TestIntegrationBlocksAnotherWholeRound(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, false)
	w.comes("d1", home, usualTwo)
	for round := range 2 {
		w.step(time.Hour)
		if err := w.everyPort("d1"); err != nil {
			t.Fatal(err)
		}
		before := w.progress("d1").LastRoundEnded
		for n := range profile.BlockCount {
			jobs := w.issue()
			if len(jobs) != 1 || int(jobs[0].GetBlock().GetNumber()) != n {
				t.Fatalf("round %d, block %d: %v", round, n, jobs)
			}
			w.goesWell(jobs[0])
			if ended := w.progress("d1").LastRoundEnded; n < profile.BlockCount-1 && !ended.Equal(before) {
				t.Fatalf("round %d ended with block %d", round, n)
			}
		}
		if !w.progress("d1").LastRoundEnded.Equal(w.now) {
			t.Errorf("round %d hasn't ended", round)
		}
	}
}

// The worker is shut out for days. Nothing closes until a port answers again.
func TestIntegrationBlocksALongBanClosesNothing(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, false)
	w.comes("d1", home, usualTwo)
	for range 5 {
		w.step(day)
		w.apply(w.found(w.askAlone("d1", "lan"), 0, complete, nil, []uint16{22, 80}, nil))
		w.clean()
	}
	w.want("shut out for five days", `SELECT count(*) FROM active_services`, "2")
	for range 2 {
		w.step(day)
		w.apply(w.found(w.askAlone("d1", "lan"), 0, complete, ports{22: ssh("9.6")}, []uint16{80}, nil))
		w.clean()
	}
	w.want("and let in again", `SELECT port FROM active_services`, "22")
}

// One device that's held doesn't cast doubt on what has closed on others.
func TestIntegrationBlocksOneHeldDeviceReopensNothing(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, false)
	w.comes("d1", home, usualTwo)
	w.comes("d2", "192.0.2.11", usualTwo)
	w.step(day)
	w.apply(w.found(w.askAlone("d1", "lan"), 0, complete, ports{22: ssh("9.6")}, []uint16{80}, nil))
	w.step(time.Minute)
	w.apply(w.found(w.askAlone("d2", "lan"), 0, complete, nil, []uint16{22, 80}, nil))
	w.clean()
	w.want("d1's port has closed", `SELECT count(*) FROM active_services WHERE device_id = 'd1'`, "1")
	w.want("d2's wait", `SELECT count(*) FROM active_services WHERE device_id = 'd2'`, "2")
}

// A device that announces a high port, and somebody wants a scan now, in which there's a block, too.
func TestIntegrationBlocksWithAnAnnouncedPort(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.comes("d2", "192.0.2.11", usualTwo)
	w.exec(`INSERT INTO passive_services (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, fields, reporter, first_seen, last_seen)
		VALUES ('acme', 'd1', 'mdns', 'tcp', 45123, 'x', 'lan', $1, '', '{"service": "_http._tcp"}', 'e1', $2, $2)`, home, w.now)
	w.step(day)
	w.exec(`UPDATE enrichment_schedule SET due_at = $1`, w.now) // or else one can be so late that blocks give way
	if err := w.request("d1"); err != nil {
		t.Fatal(err)
	}
	if err := w.request("d2"); err != nil {
		t.Fatal(err)
	}
	jobs := w.issue()
	if len(jobs) != 2 || jobs[0].GetBlock() == nil {
		t.Fatalf("there are the jobs %v", jobs)
	}
	if tcp, _ := contract.PortsIn(jobs[0].GetProfile().GetTcpPorts()); !tcp.Has(45123) {
		t.Error("the port isn't tried")
	}
}

// The worker restarts during the block, and does the first phase again. That's no second look.
func TestIntegrationBlocksAFirstPhaseCountsOnce(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	silent := func() {
		w.step(day)
		j := w.askAlone("d1", "lan")
		for range 2 { // the second time is after the restart
			w.apply(w.found(j, 0, complete, ports{22: ssh("9.6")}, nil, []uint16{80}))
			w.step(time.Minute)
		}
		w.goesWell(j)
		w.clean()
	}
	for look := 1; look < silentLooks; look++ {
		silent()
		w.want(fmt.Sprintf("after %d silent looks", look), `SELECT count(*) FROM active_services WHERE port = 80`, "1")
	}
	silent()
	w.want("after enough of them", `SELECT count(*) FROM active_services WHERE port = 80`, "0")
}

// Whoever wants every port and whoever cancels take their locks in the same order.
func TestIntegrationBlocksCancelAndRequestAtOnce(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, false)
	w.comes("d1", home, usualTwo)
	w.step(2 * day) // it's due, so cancelling changes its line in the schedule
	w.exec(`INSERT INTO device_block_state (org_id, device_id, address_space_id, manual_next_block) VALUES ('acme', 'd1', 'lan', 0)
		ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE SET manual_next_block = 0`)
	app := dbtest.AppOf(w.pool)
	first, err := app.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Rollback(t.Context()) }()
	// The first half of a request.
	if _, err := first.Exec(t.Context(), `UPDATE device_block_state SET manual_next_block = 0 WHERE device_id = 'd1'`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- pgx.BeginFunc(t.Context(), app, func(tx pgx.Tx) error {
			_, err := Cancel(t.Context(), tx, "acme", "d1", w.now)
			return err
		})
	}()
	for range 500 { // until it waits for the first one
		if w.one(`SELECT count(*) FROM pg_locks WHERE NOT granted AND locktype IN ('transactionid', 'tuple')`) != "0" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	// And the second one.
	_, err = first.Exec(t.Context(), `UPDATE enrichment_schedule SET reason = 'requested' WHERE device_id = 'd1'`)
	if err == nil {
		err = first.Commit(t.Context())
	}
	if other := <-done; err != nil || other != nil {
		t.Errorf("one of them is thrown out: %v, %v", err, other)
	}
}

// A worker does the same job twice, because the bus didn't hear that it was done. That's harm once.
func TestIntegrationBlocksOneJobHarmsOnce(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.step(day)
	j := w.block("d1")
	w.hangs(j)
	w.hangs(j)
	if n := w.one(`SELECT harm_count FROM device_block_state WHERE device_id = 'd1'`); n != "1" {
		t.Errorf("harm %s, want 1", n)
	}
}

// The worker is stopped in the moment in which the device hangs. It's harm all the same.
func TestIntegrationBlocksHarmThatWasGivenBack(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.step(day)
	res := w.blockResult(w.block("d1"), cutShort, 0, nil, nil, true, false, false, false)
	res.GivenBack = true
	w.apply(res)
	if n := w.one(`SELECT max(harm_count) FROM device_block_state WHERE device_id = 'd1'`); n != "1" {
		t.Errorf("harm %s, want 1", n)
	}
}

// The device has another address since the block began, so nobody could answer at the old one. That's no harm.
func TestIntegrationBlocksADeviceThatMovedIsntHarmed(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.step(day)
	j := w.block("d1")
	w.step(time.Minute)
	w.unbind("lan", home)
	w.bind("d1", "lan", "192.0.2.77")
	w.hangs(j)
	if n := w.one(`SELECT harm_count FROM device_block_state WHERE device_id = 'd1'`); n != "0" {
		t.Errorf("harm %s, want 0", n)
	}
}

// Nothing has answered, and only an eye had seen the device. What was tried counts once the eye sees it again.
func TestIntegrationBlocksOnlyAnEyeSaw(t *testing.T) {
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
	try := func(from uint32) {
		t.Helper()
		jobs := w.issue()
		if len(jobs) != 1 || jobs[0].GetBlock().GetStartPort() != from || !jobs[0].GetBlock().GetEyeSaw() {
			t.Fatalf("want a block from port %d: %v", from, jobs)
		}
		w.step(time.Minute)
		res := w.blockResult(jobs[0], cutShort, 0, nil, nil, false, false, false, false)
		res.BlockTriedTo = from + 249
		w.apply(res)
		if n := w.issue(); len(n) != 0 {
			t.Fatal("the next one comes at once")
		}
		w.step(eyeWait)
	}
	try(1)
	if st := w.progress("d1"); st.TriedPorts != 0 {
		t.Errorf("%d ports count, and no eye has seen it since", st.TriedPorts)
	}
	try(1)
	see()
	try(251)
	if st := w.progress("d1"); st.TriedPorts != 250 || !st.Unchecked {
		t.Errorf("an eye has seen it since: %+v", st)
	}
	if n := w.one(`SELECT max(harm_count) FROM device_block_state`); n != "0" {
		t.Error("it counts as harm")
	}
}

// A person lets a device have them again. Then an ordinary scan has to find it well first, and it's done gently.
func TestIntegrationBlocksAllowedAgain(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	allow := func(device string) error {
		return pgx.BeginFunc(t.Context(), dbtest.AppOf(w.pool), func(tx pgx.Tx) error {
			return AllowAllPorts(t.Context(), tx, "acme", identity.DeviceID(device))
		})
	}
	w.comes("plug", home, usualTwo)
	w.comes("prt", "198.51.100.7", ports{9100: {}})
	if err := allow("plug"); !errors.Is(err, ErrNothingToAllow) {
		t.Errorf("nothing keeps it from them: %v", err)
	}
	w.step(day)
	w.hangs(w.block("plug"))
	w.step(day)
	w.looksAt("plug", nil)
	if st := w.progress("plug"); st.WhyNot != BlockWhyHarmSuspected || !st.MayAllow {
		t.Fatalf("it isn't off: %+v", st)
	}
	if err := allow("plug"); err != nil {
		t.Fatal(err)
	}
	if st := w.progress("plug"); st.WhyNot != BlockWhyNone || st.MayAllow {
		t.Errorf("after that: %+v", st)
	}
	w.step(day)
	if j := w.looksAt("plug", usualTwo); j.GetBlock() != nil {
		t.Error("a block before anybody knows that it's well")
	}
	w.step(day)
	if j := w.block("plug"); j.GetBlock().GetRate() != 12 {
		t.Errorf("%d a second", j.GetBlock().GetRate())
	}
	var not *ErrBlocksNotEligible
	if err := allow("prt"); !errors.As(err, &not) || not.Why != BlockWhyPrinter || w.progress("prt").MayAllow {
		t.Errorf("a printer: %v", err)
	}
	// One that ordinary scans have stopped three times.
	w.exec(`UPDATE enrichment_schedule SET stopped_looks = 3 WHERE device_id = 'plug'`)
	if st := w.progress("plug"); st.WhyNot != BlockWhyStoppedAnswering || !st.MayAllow {
		t.Errorf("stopped three times: %+v", st)
	}
	if err := allow("plug"); err != nil || w.whyNot("plug") != BlockWhyNone {
		t.Errorf("and allowed again: %v, %q", err, w.whyNot("plug"))
	}
}

// While blocks are on, nobody gets every port at 200 a second, whatever was once set for the device.
func TestIntegrationBlocksTakeThePlaceOfEveryPortAtOnce(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.newcomer("d1", home)
	w.configure("d1", Settings{Full: true})
	if p := w.askAlone("d1", "lan").GetProfile(); p.GetName() != "default" || p.GetRate() != 50 {
		t.Errorf("it gets the profile %s at %d a second", p.GetName(), p.GetRate())
	}
}

// A block that never gets anywhere isn't tried for ever.
func TestIntegrationBlocksARoundGivesUp(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, false)
	w.comes("d1", home, usualTwo)
	if err := w.everyPort("d1"); err != nil {
		t.Fatal(err)
	}
	for try := range roundTries {
		jobs := w.issue()
		if len(jobs) != 1 {
			t.Fatalf("try %d: %d jobs", try, len(jobs))
		}
		res := w.blockResult(jobs[0], refused, 0, nil, nil, false, false, false, false)
		res.Targets, res.Block = nil, try > 0 // an older worker doesn't say that it was a block
		w.apply(res)
		w.step(roundRetry)
	}
	if w.progress("d1").ManualRunning || len(w.issue()) != 0 {
		t.Error("it goes on")
	}
}

// Off means nothing at all: ordinary scans leave nothing behind about blocks, and have the usual ports.
func TestIntegrationBlocksOffLeavesNothing(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.comes("d1", home, usualTwo)
	w.step(day)
	j := w.looksAt("d1", nil)
	if tcp, _ := contract.PortsIn(j.GetProfile().GetTcpPorts()); tcp.Has(4001) {
		t.Error("it tries more than the usual ports")
	}
	w.step(day)
	w.apply(w.found(w.askAlone("d1", "lan"), 0, complete, nil, []uint16{22, 80}, nil))
	w.cancel("d1")
	for _, table := range []string{"device_block_state", "block_coverage", "block_harm_events", "block_stops"} {
		if n := w.one(`SELECT count(*) FROM ` + table); n != "0" {
			t.Errorf("%s has %s lines", table, n)
		}
	}
}

// The simulation: a plug hangs while it's part of another device, and then somebody takes the merge back. The harm goes with
// whoever had the address.
func TestIntegrationBlocksHarmGoesAlongAfterASplit(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("plug", home, usualTwo)
	w.device("other")
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'plug', 'other', $1)`, w.now)
	w.exec(`UPDATE bindings SET device_id = 'other'`)
	w.step(day)
	w.looksAt("other", usualTwo)
	w.step(day)
	w.hangs(w.block("other"))
	w.exec(`DELETE FROM device_aliases`)
	w.exec(`UPDATE bindings SET device_id = 'plug'`)
	w.step(2 * day)
	if j := w.looksAt("plug", nil); j.GetBlock() != nil {
		t.Error("it gets the next block at once")
	}
	if why := w.whyNot("plug"); why != BlockWhyHarmSuspected {
		t.Errorf("harmed, and silent at the next scan: %q", why)
	}
}

// The simulation: a phone slept through a block that only an eye had vouched for, and the eye sees it hours later. So nobody knows
// that it was there.
func TestIntegrationBlocksAnEyeThatSeesItTooLate(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		after time.Duration
		ports int
	}{"right after": {5 * time.Minute, 250}, "hours later": {5 * time.Hour, 0}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := blocksWorld(t, true)
			w.comes("phone", home, usualTwo)
			w.step(day)
			w.exec(`UPDATE devices SET last_seen = $1`, w.now)
			j := w.block("phone")
			res := w.blockResult(j, cutShort, 0, nil, nil, false, false, false, false)
			res.BlockTriedTo = 250
			w.apply(res)
			w.step(c.after)
			w.exec(`UPDATE bindings SET last_confirmed_alive = $1`, w.now)
			w.clean()
			w.step(day)
			w.exec(`UPDATE bindings SET last_confirmed_alive = $1`, w.now)
			w.block("phone")
			if st := w.progress("phone"); st.TriedPorts != c.ports {
				t.Errorf("%d ports count, want %d", st.TriedPorts, c.ports)
			}
		})
	}
}
