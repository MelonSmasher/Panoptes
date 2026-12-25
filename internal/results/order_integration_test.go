//go:build integration

package results

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// places says how many jobs a worker does at a time, and that it's there.
func (w *world) places(worker string, n int) {
	w.t.Helper()
	w.exec(`UPDATE workers SET places = $2, jobs = 0, checked_at = $3 WHERE worker_id = $1`, worker, n, w.now)
}

// many adds devices with addresses in 192.0.2.0/24 that have been there for long.
func (w *world) many(prefix string, n int) {
	w.t.Helper()
	for i := range n {
		id := fmt.Sprintf("%s%02d", prefix, i)
		w.device(id)
		w.bind(id, "lan", fmt.Sprintf("192.0.2.%d", i+1))
	}
	w.clean()
}

// ends has some jobs end.
func (w *world) ends(jobs ...*enrichv1.Job) {
	w.t.Helper()
	for _, j := range jobs {
		w.apply(w.found(j, 0, complete, nil, []uint16{80}, nil))
	}
}

func names(jobs []*enrichv1.Job) string {
	var list []string
	for _, j := range jobs {
		list = append(list, j.GetDeviceId())
	}
	return strings.Join(list, " ")
}

// turnsUp adds a device whose arrival is news, or with baseline one that was just there.
func (w *world) turnsUp(id, ip string, baseline bool) {
	w.t.Helper()
	w.device(id)
	w.bind(id, "lan", ip)
	w.exec(`INSERT INTO events (org_id, event_id, occurred_at, type, device_id, baseline, event) VALUES ('acme', 'new-' || $1, $2, 'device.new', $1, $3, '')`, id, w.now, baseline)
	w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason, asked_at) VALUES ('acme', $1, 'lan', $2, 'new_device', $2)`, id, w.now)
}

// No more jobs are out than live workers have places, less one for new devices.
func TestIntegrationOnlySoManyJobsAreOut(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.places("w1", 4)
	w.many("d", 60)
	var out []*enrichv1.Job
	more := func(what string, want int) {
		t.Helper()
		got := w.issue()
		if len(got) != want {
			t.Errorf("%s: %d more jobs, want %d", what, len(got), want)
		}
		out = append(out, got...)
	}
	more("one worker", 3)
	more("nothing has changed", 0)
	w.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w2', 'lan')`)
	w.places("w2", 4)
	more("another that hasn't enrolled", 0)
	w.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey) VALUES ('acme', 'w2', 'U' || repeat('B', 55))`)
	more("another", 4)
	w.places("w2", 10)
	more("which does ten at a time", 6)
	w.places("w2", 0)
	w.ends(out...)
	out = nil
	more("which hasn't said how many", 7)
	w.ends(out[0])
	more("one has ended", 1)

	w.ends(out...)
	w.exec(`UPDATE workers SET checked_at = $1 WHERE worker_id = 'w2'`, w.now.Add(-3*time.Minute))
	more("it has been silent for 3 minutes", 3)
	w.exec(`UPDATE workers SET checked_at = $1 WHERE worker_id = 'w1'`, w.now.Add(-3*time.Minute))
	w.ends(out...)
	more("nobody is there", 0)

	// A job that's running counts for as long as it can take, and not only until nobody may start it any more.
	w.step(90 * time.Minute)
	w.places("w1", 4)
	w.exec(`UPDATE enrichment_schedule SET due_at = $1`, w.now)
	out = nil
	more("later", 3)
	w.step(90 * time.Minute)
	w.places("w1", 4)
	more("they're still running", 0)
	w.step(time.Hour)
	w.places("w1", 4)
	more("they're lost", 3)
}

// Someone new goes before all others, and there's a place for them even while everything is busy.
func TestIntegrationNewDevicesFirst(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.places("w1", 4)
	w.many("d", 20)
	w.exec(`UPDATE enrichment_schedule SET goes_first = false`)
	busy := w.issue()
	if len(busy) != 3 {
		t.Fatalf("%d jobs are out, want 3", len(busy))
	}
	w.turnsUp("new", "192.0.2.100", false)
	w.turnsUp("found", "192.0.2.101", true)
	if got := names(w.issue()); got != "new" {
		t.Errorf("all other places are taken, and it's the turn of %q, want the new one", got)
	}
	if err := w.request("d19"); err != nil {
		t.Fatal(err)
	}
	w.ends(busy...)
	w.turnsUp("new2", "192.0.2.102", false)
	w.exec(`UPDATE enrichment_schedule SET reason = 'address_changed' WHERE device_id = 'd18'`)
	// "new" still has its place, so there are three. The fifth job of all goes by age.
	busy = w.issue()
	if got := names(busy); got != "d03 d19 new2" {
		t.Errorf("one that a person asked for, a new one and the one that has waited for longest were next, and it's the turn of %q", got)
	}
	w.ends(busy[0])
	if got := names(w.issue()); got != "d18" {
		t.Errorf("one with another address was next, and it's the turn of %q", got)
	}
	w.want("who goes first", `SELECT device_id FROM enrichment_schedule WHERE goes_first ORDER BY 1`, "new", "new2")
}

// The request for a new device often gets lost, because it has no address yet. Its first address then counts as a
// change. That it's new still counts, until it has been scanned.
func TestIntegrationNewWhateverTheReason(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.places("w1", 4)
	for _, id := range []string{"changed", "scheduled", "requested"} {
		w.turnsUp(id, map[string]string{"changed": "192.0.2.1", "scheduled": "192.0.2.2", "requested": "192.0.2.3"}[id], false)
	}
	w.exec(`UPDATE enrichment_schedule SET reason = CASE device_id WHEN 'changed' THEN 'address_changed' ELSE device_id END`)
	jobs := w.issue()
	if len(jobs) != 3 {
		t.Fatalf("%d jobs, want 3", len(jobs))
	}
	w.want("all are new", `SELECT count(*) FROM enrichment_jobs WHERE goes_first`, "3")

	// One that was refused is still new. The others aren't any more.
	refused := w.found(jobs[0], 0, enrichv1.JobOutcome_JOB_OUTCOME_REFUSED, nil, nil, nil)
	refused.Targets = nil
	w.apply(refused)
	w.ends(jobs[1:]...)
	w.want("after their jobs", `SELECT device_id, goes_first FROM enrichment_schedule ORDER BY 1`, "changed true", "requested false", "scheduled false")
	// And that's so in every address space.
	w.bind("scheduled", "lab", "198.51.100.1")
	w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) VALUES ('acme', 'scheduled', 'lab', $1, 'address_changed')`, w.now)
	w.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w1', 'lab')`)
	w.issue()
	w.want("elsewhere", `SELECT goes_first FROM enrichment_schedule WHERE address_space_id = 'lab'`, "false")
}

// Whoever makes up devices gets some to go first, and people hear of it. The rest has to wait like all others, and
// those don't starve.
func TestIntegrationAFloodOfNewDevices(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.places("w1", 4)
	w.many("d", 3)
	w.exec(`UPDATE enrichment_schedule SET goes_first = false, due_at = $1`, w.now.Add(-time.Hour))
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
	w.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'e1', 'hq', 'North', 'lab')`)
	w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'r1', 'hq', 'lan', 'e1', 'attached', '198.51.100.0/24', 'vlan30')`)
	for i := range 50 {
		w.turnsUp(fmt.Sprintf("x%02d", i), fmt.Sprintf("198.51.100.%d", i+1), false)
	}
	w.exec(`UPDATE bindings SET sources = '[{"method": "arp", "reporter": "e1"}]' WHERE device_id LIKE 'x%'`)
	w.turnsUp("real", "203.0.113.7", false)

	var order []string
	var waiting []*enrichv1.Job
	for range 60 {
		waiting = append(waiting, w.issue()...)
		if len(waiting) == 0 {
			break
		}
		order = append(order, waiting[0].GetDeviceId())
		w.ends(waiting[0])
		waiting = waiting[1:]
	}
	at := func(id string) int { return slices.Index(order, id) }
	if len(order) != 54 {
		t.Errorf("%d devices were looked at, want all 54: %v", len(order), order)
	}
	if n := at("d02"); n < 0 || n > 20 {
		t.Errorf("the ones that are only due have to wait for %d others: %v", n, order)
	}
	if n := at("real"); n < 0 || n > 45 {
		t.Errorf("somebody else's new device has to wait for %d others: %v", n, order)
	}
	w.want("how many went first", `SELECT count(*) FROM enrichment_jobs WHERE goes_first`, "31")
	w.want("what's left", `SELECT address_space_id, network, left_now, left_free FROM first_scan_allowances ORDER BY 1, 2`,
		" ::/0 75 5", "lan 198.51.100.0/24 0 0", "lan 203.0.113.0/24 29 4")
	if told := w.overruns(); len(told) != 1 || told[0] != "e1 North hq vlan30 early" {
		t.Errorf("people are told %q", told)
	}
}

func (w *world) overruns() (list []string) {
	w.t.Helper()
	for _, ev := range w.toldOf("eye.overrun") {
		o := ev.GetEyeOverrun()
		s := fmt.Sprintf("%s %s %s %s", o.GetEyeId(), o.GetEyeName(), o.GetSiteId(), o.GetInterface())
		if o.GetEarly() {
			s += " early"
		}
		list = append(list, s)
	}
	return list
}

// Two address spaces with the same worker share its places.
func TestIntegrationSharedPlaces(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.places("w1", 4)
	w.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w1', 'lab')`)
	w.many("d", 10)
	for i := range 10 {
		id := fmt.Sprintf("lab%d", i)
		w.device(id)
		w.bind(id, "lab", fmt.Sprintf("192.0.2.%d", i+1))
	}
	w.clean()
	if jobs := w.issue(); len(jobs) != 3 {
		t.Errorf("%d jobs are out in two address spaces, want 3: %s", len(jobs), names(jobs))
	}

	// A worker of its own has its own places.
	w.exec(`DELETE FROM worker_address_spaces WHERE address_space_id = 'lab'`)
	w.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w2', 'lab')`)
	w.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey) VALUES ('acme', 'w2', 'U' || repeat('B', 55))`)
	w.places("w2", 2)
	w.exec(`DELETE FROM enrichment_jobs`)
	w.exec(`UPDATE enrichment_schedule SET due_at = $1`, w.now)
	w.issue()
	w.want("how many are out", `SELECT address_space_id, count(*) FROM enrichment_jobs GROUP BY 1 ORDER BY 1`, "lab 1", "lan 3")
}

// A new device waits a moment, so that its addresses all go into one job. What a person has asked for stays that.
func TestIntegrationAskWaitsForTheSecondAddress(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.1")
	ask := func(reason identity.EnrichReason) {
		t.Helper()
		tx, err := w.pool.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if err := Ask(t.Context(), tx, "acme", "d1", "lan", reason); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	// How long somebody has to wait who hasn't been asked about before. However slow the test is, this is by the database's clock.
	ask(identity.EnrichNewDevice)
	w.want("a new device", `SELECT reason, round(extract(epoch FROM due_at - asked_at))::text FROM enrichment_schedule`, "new_device 2")
	w.exec(`UPDATE enrichment_schedule SET due_at = asked_at + interval '1 second'`)
	ask(identity.EnrichIPv4Changed)
	w.want("its second address doesn't put it off", `SELECT reason, due_at < asked_at + interval '2 seconds' FROM enrichment_schedule`, "new_device true")
	w.exec(`UPDATE enrichment_schedule SET due_at = now() - interval '1 minute', reason = 'requested'`)
	ask(identity.EnrichIPv4Changed)
	w.want("a person has asked, and then its address changes", `SELECT reason, due_at < now() FROM enrichment_schedule`, "requested true")
}

// If a device's addresses are gone, or somebody else's, when the results come, nothing is known of it. That doesn't
// count as a scan that found nothing, and a new device stays new.
func TestIntegrationAScanOfNobody(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(w *world){
		"it's gone":              func(w *world) { w.unbind("lan", "192.0.2.1") },
		"it's somebody else's":   func(w *world) { w.device("d2"); w.bind("d2", "lan", "192.0.2.1") },
		"it went, and came back": func(w *world) { w.bind("d1", "lan", "192.0.2.1") },
	} {
		w := newWorld(t, Config{})
		w.turnsUp("d1", "192.0.2.1", false)
		job := w.issue()[0]
		change(w)
		w.step(time.Minute)
		w.apply(w.found(job, 0, complete, ports{22: ssh("9.6")}, []uint16{80}, nil))
		w.want(name+": the services", services)
		w.want(name+": how it ended", `SELECT outcome, goes_first, first_complete_at IS NULL FROM enrichment_schedule WHERE device_id = 'd1'`, "cut_short true true")
		w.want(name+": when it's due", `SELECT due_at - finished_at <= interval '2 hours' FROM enrichment_schedule WHERE device_id = 'd1'`, "true")
	}

	// One address of two is enough, such as when an IPv6 address is only used for a while.
	w := newWorld(t, Config{})
	w.turnsUp("d1", "192.0.2.1", false)
	w.bind("d1", "lan", "2001:db8::1")
	job := w.issue()[0]
	w.unbind("lan", "2001:db8::1")
	res := w.found(job, 0, complete, ports{22: ssh("9.6")}, []uint16{80}, nil)
	res.Targets = append(res.Targets, w.found(job, 1, complete, ports{22: ssh("9.6")}, []uint16{80}, nil).Targets...)
	w.apply(res)
	w.want("one of two", `SELECT outcome, goes_first FROM enrichment_schedule WHERE device_id = 'd1'`, "complete false")
}

// A worker that's stopped gives its jobs back, and does them again once it's there. Meanwhile they take up its places,
// and there's still one for somebody new.
func TestIntegrationJobsThatWereGivenBack(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.places("w1", 4)
	w.many("d", 10)
	out := w.issue()
	if len(out) != 3 {
		t.Fatalf("%d jobs are out, want 3", len(out))
	}
	stopped := func(j *enrichv1.Job, back bool) {
		res := w.found(j, 0, cutShort, nil, []uint16{80}, nil)
		res.GivenBack = back
		w.apply(res)
	}
	for _, j := range out {
		stopped(j, true)
	}
	if more := w.issue(); len(more) != 0 {
		t.Errorf("all are about to go on, and %d more are out: %s", len(more), names(more))
	}
	w.turnsUp("new", "192.0.2.100", false)
	if got := names(w.issue()); got != "new" {
		t.Errorf("it's the turn of %q, want the new one", got)
	}
	w.ends(out[0])         // the second time, it gets to the end
	stopped(out[1], false) // and this one runs out of time
	if more := w.issue(); len(more) != 2 {
		t.Errorf("two have really ended, and %d more are out: %s", len(more), names(more))
	}
}

// A worker is stopped in the middle of a device's first look, twice, as with updates. However often that happens, the
// look that gets to its end is the first one, and what it finds is no news. Two looks that run out of time are as
// good as a complete one, since with some devices there's never any other.
func TestIntegrationAFirstLookThatIsInterrupted(t *testing.T) {
	t.Parallel()
	for name, back := range map[string]bool{"the worker is stopped": true, "it runs out of time": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{})
			e := w.newcomer("d1", home)
			w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) VALUES ('acme', 'd1', 'lan', $1, 'new_device')`, w.now)
			job := w.issue()[0]
			cut := func(j *enrichv1.Job) {
				res := w.found(j, 0, cutShort, ports{22: ssh("9.6")}, nil, nil)
				res.GivenBack = back
				w.apply(res)
				w.step(3 * time.Hour / 2)
			}
			cut(job)
			if again := w.issue(); back && len(again) != 0 {
				t.Errorf("the job goes on, and there's another one for the same device: %s", names(again))
			}
			if !back {
				w.exec(`UPDATE enrichment_schedule SET due_at = $1`, w.now)
				job = w.issue()[0]
			}
			cut(job)
			w.want("whether the first look is over", `SELECT first_looked_at IS NULL FROM enriched_addresses`, fmt.Sprint(back))
			if !back {
				return
			}
			w.want("the ports so far are there", `SELECT port FROM active_services`, "22")
			w.want("nobody takes it for a scan that has ended", `SELECT count(*) FROM enrichment_jobs WHERE finished_at IS NULL`, "1")
			w.apply(w.found(job, 0, complete, ports{22: ssh("9.6"), 443: {Protocol: "http"}, 8080: {Protocol: "http"}}, []uint16{80}, nil))
			w.want("now it is", `SELECT first_looked_at IS NULL FROM enriched_addresses`, "false")
			e.want("nothing of that is news", "d1")
		})
	}
}

// cancel does what the button does.
func (w *world) cancel(device identity.DeviceID) (any bool) {
	w.t.Helper()
	if err := pgx.BeginFunc(w.t.Context(), dbtest.AppOf(w.pool), func(tx pgx.Tx) (err error) {
		any, err = Cancel(w.t.Context(), tx, "acme", device, w.now)
		return err
	}); err != nil {
		w.t.Fatal(err)
	}
	return any
}

// Somebody cancels a look: the job ends, and there's no other one until it would be time anyway.
func TestIntegrationCancelling(t *testing.T) {
	t.Parallel()
	const row = `SELECT reason, outcome, short_looks, refused_looks, round(extract(epoch FROM due_at - finished_at) / 3600)::text FROM enrichment_schedule`
	for name, c := range map[string]struct {
		outcome enrichv1.JobOutcome
		want    string
	}{
		"in the middle of it":    {cutShort, "scheduled cancelled 0 0 24"},
		"before it begins":       {enrichv1.JobOutcome_JOB_OUTCOME_REFUSED, "scheduled cancelled 0 0 24"},
		"when it's nearly over":  {complete, "scheduled complete 0 0 24"},
		"and the worker is gone": {},
	} {
		w := newWorld(t, Config{})
		w.device("d1")
		w.bind("d1", "lan", home)
		if w.cancel("d1") {
			t.Errorf("%s: there was nothing to cancel", name)
		}
		job := w.ask("d1", "lan")
		if err := w.request("d1"); err != nil { // somebody wants another look after this one
			t.Fatal(err)
		}
		w.step(time.Minute)
		if !w.cancel("d1") || w.cancel("d1") {
			t.Errorf("%s: it isn't cancelled once", name)
		}
		w.want(name+": what the worker hears", `SELECT count(*) FROM enrichment_jobs WHERE cancelled_at IS NOT NULL AND finished_at IS NULL`, "1")
		if c.outcome == 0 {
			w.step(3 * time.Hour)
			w.places("w1", 4)
			if jobs := w.issue(); len(jobs) != 0 {
				t.Errorf("%s: the job is lost, and %d others are out", name, len(jobs))
			}
			w.want(name+": the next one is a whole interval after that", `SELECT due_at, reason FROM enrichment_schedule`, fmt.Sprintf("%v scheduled", w.now.Add(day-3*time.Hour)))
			if err := w.request("d1"); err != nil {
				t.Fatal(err)
			}
			if jobs := w.issue(); len(jobs) != 1 {
				t.Errorf("%s: somebody has asked again, and %d jobs are out", name, len(jobs))
			}
			// Whoever asks for another one after cancelling gets it once the cancelled one is lost.
			w.cancel("d1")
			if err := w.request("d1"); err != nil {
				t.Fatal(err)
			}
			w.step(3 * time.Hour)
			w.places("w1", 4)
			if jobs := w.issue(); len(jobs) != 1 {
				t.Errorf("%s: cancelled and asked for again, and %d jobs are out", name, len(jobs))
			}
			continue
		}
		res := w.found(job, 0, c.outcome, ports{22: ssh("9.6")}, nil, nil)
		if c.outcome == enrichv1.JobOutcome_JOB_OUTCOME_REFUSED {
			res.Targets = nil
		}
		w.apply(res)
		got := w.lines(row)
		if c.outcome == complete && len(got) == 1 && strings.HasPrefix(got[0], "scheduled complete 0 0 2") {
			got[0] = c.want // some come earlier, some later, as with any other look
		}
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
		if jobs := w.issue(); len(jobs) != 0 {
			t.Errorf("%s: %d more jobs are out", name, len(jobs))
		}
	}

	// If everything had been tried by then, what it found is true. But nobody counts what was silent.
	w := newWorld(t, Config{})
	w.newcomer("d1", home)
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, ports{22: ssh("9.6"), 80: {Protocol: "http"}}, nil, nil))
	for range silentLooks + 1 {
		w.step(day)
		job := w.ask("d1", "lan")
		w.cancel("d1")
		w.apply(w.found(job, 0, complete, ports{22: ssh("9.7")}, nil, []uint16{80}))
	}
	w.want("cancelled, and done by then", `SELECT outcome, cancelled FROM enrichment_schedule`, "complete true")
	w.want("what it found", `SELECT port, version FROM active_services ORDER BY port`, "22 9.7", "80 ")

	// What somebody has asked for and nobody has begun is taken back.
	w = newWorld(t, Config{})
	w.device("d1")
	w.bind("d1", "lan", home)
	if err := w.request("d1"); err != nil {
		t.Fatal(err)
	}
	if !w.cancel("d1") {
		t.Error("the request isn't taken back")
	}
	if jobs := w.issue(); len(jobs) != 0 {
		t.Errorf("it's looked at all the same: %d jobs", len(jobs))
	}
}

// A device stops answering in the middle of a scan. What was found counts, nothing closes, and the next look is in two
// hours. After one that gets through, all is well.
func TestIntegrationADeviceThatStopsAnswering(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	e := w.newcomer("d1", home)
	look := func(outcome enrichv1.JobOutcome, open ports, closed []uint16, stopped bool) {
		w.step(day)
		res := w.found(w.ask("d1", "lan"), 0, outcome, open, closed, nil)
		res.Targets[0].StoppedAnswering = stopped
		w.apply(res)
	}
	look(complete, ports{22: ssh("9.6"), 80: {Protocol: "http"}}, []uint16{443}, false)
	for n := range 2 {
		look(cutShort, ports{80: {Protocol: "http"}}, []uint16{443}, true)
		w.want("there's no other one soon", `SELECT due_at - finished_at > interval '20 hours' FROM enrichment_schedule`, "true")
		w.want("it's noted", `SELECT stopped_looks, stopped_at = finished_at, outcome FROM enrichment_schedule`, fmt.Sprintf("%d true cut_short", n+1))
	}
	w.want("nothing has closed", `SELECT port FROM active_services ORDER BY port`, "22", "80")
	e.want("and nobody hears of anything", "d1")
	look(complete, ports{22: ssh("9.6"), 80: {Protocol: "http"}}, []uint16{443}, false)
	w.want("it got through", `SELECT stopped_looks, stopped_at < finished_at FROM enrichment_schedule`, "0 true")
}

// A new device stops answering in its first two looks. What a third one finds beyond them may have been there all along, so
// it's no news.
func TestIntegrationTwoLooksThatStopped(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	e := w.newcomer("d1", home)
	for range enoughShort {
		w.step(day)
		res := w.found(w.ask("d1", "lan"), 0, cutShort, ports{22: ssh("9.6")}, []uint16{80}, nil)
		res.Targets[0].StoppedAnswering = true
		w.apply(res)
	}
	w.want("the first look is over", `SELECT first_looked_at IS NOT NULL FROM enriched_addresses`, "true")
	w.want("what has been tried", `SELECT tcp::text FROM tried_ports`, "{[22,23),[80,81)}")
	e.news("d1")
	w.step(day)
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, ports{22: ssh("9.6"), 80: {Protocol: "http"}, 443: {Protocol: "http"}}, nil, nil))
	e.want("only what was closed before", "d1", "opened "+home+" 80")
}

// The same, and meanwhile somebody else had the address. What nobody had got to before that is no news either.
func TestIntegrationStoppedAwayAndBack(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	e := w.newcomer("d1", home)
	for range enoughShort {
		w.step(day)
		w.apply(w.found(w.ask("d1", "lan"), 0, cutShort, ports{22: ssh("9.6")}, []uint16{80}, nil))
	}
	w.move("d1", office)
	w.device("d2")
	w.move("d2", home)
	w.look("d2", complete, map[string]ports{home: {22: ssh("9.7")}})
	w.move("d2")
	w.move("d1", home)
	e.news("d1")
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, ports{22: ssh("9.6"), 80: {Protocol: "http"}, 443: {Protocol: "http"}}, nil, nil))
	e.want("only what was closed before", "d1", "opened "+home+" 80")
}

// A look that's overdue can be cancelled as well, and so can one whose job is lost. The next one is a whole interval from
// then, and not at some time that's over.
func TestIntegrationCancellingWhatsOverdue(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	w.bind("d1", "lan", home)
	const later = `SELECT due_at FROM enrichment_schedule`
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, ports{22: ssh("9.6")}, nil, nil))
	w.step(30 * time.Hour)
	if !w.cancel("d1") {
		t.Error("it's overdue, and can't be cancelled")
	}
	w.want("overdue", later, fmt.Sprint(w.now.Add(day)))
	if jobs := w.issue(); len(jobs) != 0 {
		t.Errorf("it's looked at all the same: %d jobs", len(jobs))
	}
	w.ask("d1", "lan")
	w.step(5 * time.Hour)
	if !w.cancel("d1") {
		t.Error("its job is lost, and it can't be cancelled")
	}
	w.want("lost", later, fmt.Sprint(w.now.Add(day)))
	state := func() State {
		t.Helper()
		scans, err := Scans(t.Context(), w.pool, "acme", "d1", w.now)
		if err != nil || len(scans) != 1 {
			t.Fatalf("%v, %v", scans, err)
		}
		return scans[0].State
	}
	if s := state(); s != Planned {
		t.Errorf("nobody is at it, and it says %v", s)
	}
	if err := w.request("d1"); err != nil {
		t.Fatal(err)
	}
	w.places("w1", 4)
	if jobs := w.issue(); len(jobs) != 1 {
		t.Errorf("somebody wants it now, and %d jobs are out", len(jobs))
	}
}

// Somebody cancels the first look at a device that has just come, and it's done by then. There's none soon to see what
// wasn't up yet, and none because of other devices whose ports close at the same time.
func TestIntegrationCancelledLooksStayThat(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	soon := `SELECT count(*) FROM enrichment_schedule WHERE device_id = '%s' AND due_at < finished_at + interval '20 hours'`
	for i, cancelled := range []bool{true, false} {
		id := fmt.Sprintf("new%d", i)
		w.newcomer("other"+id, fmt.Sprintf("192.0.2.%d", 100+i)) // so that arrivals are news
		w.apply(w.found(w.ask("other"+id, "lan"), 0, complete, ports{22: ssh("9.6")}, nil, nil))
		w.turnsUp(id, fmt.Sprintf("192.0.2.%d", 50+i), false)
		job := w.ask(id, "lan")
		if cancelled {
			w.cancel(identity.DeviceID(id))
		}
		w.apply(w.found(job, 0, complete, ports{22: ssh("9.6")}, nil, nil))
		w.want(id, fmt.Sprintf(soon, id), map[bool]string{true: "0", false: "1"}[cancelled])
	}

	w = newWorld(t, Config{})
	for i := range 3 {
		id := fmt.Sprintf("d%d", i)
		w.newcomer(id, fmt.Sprintf("192.0.2.%d", i+1))
		w.apply(w.found(w.ask(id, "lan"), 0, complete, ports{22: ssh("9.6"), 80: {Protocol: "http"}}, nil, nil))
	}
	w.step(day)
	for i := range 3 {
		id := fmt.Sprintf("d%d", i)
		job := w.ask(id, "lan")
		if i == 0 {
			w.cancel(identity.DeviceID(id))
		}
		w.apply(w.found(job, 0, complete, nil, []uint16{22, 80}, nil))
	}
	w.clean()
	w.want("its ports are back", `SELECT count(*) FROM active_services WHERE device_id = 'd0'`, "2")
	w.want("the cancelled one", fmt.Sprintf(soon, "d0"), "0")
	w.want("another one", fmt.Sprintf(soon, "d1"), "1")
}

// Somebody cancels a look that has left closings in doubt. Then there's none soon either.
func TestIntegrationCancellingInDoubt(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	for i := range 3 {
		id := fmt.Sprintf("d%d", i)
		w.newcomer(id, fmt.Sprintf("192.0.2.%d", i+1))
		w.apply(w.found(w.ask(id, "lan"), 0, complete, ports{22: ssh("9.6"), 80: {Protocol: "http"}}, nil, nil))
	}
	w.step(day)
	for i := range 3 {
		id := fmt.Sprintf("d%d", i)
		job := w.ask(id, "lan")
		if i == 2 {
			w.cancel("d2")
		}
		w.apply(w.found(job, 0, cutShort, nil, []uint16{22, 80}, nil))
	}
	w.want("the last one's ports are in doubt", `SELECT count(*) FROM doubted_closings WHERE device_id = 'd2' AND held`, "2")
	w.want("and it isn't looked at soon", `SELECT due_at - finished_at = interval '24 hours' FROM enrichment_schedule WHERE device_id = 'd2'`, "true")
}
