//go:build integration

package ingest

import (
	"fmt"
	"slices"
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
)

// sweepOf30 is a sweep of 192.0.2.0/27 in which each address has the host that's this many further on.
func (w *world) sweepOf30(minute float64, further int) *envelopev1.Envelope {
	var pairs []string
	for n := range 30 {
		pairs = append(pairs, fmt.Sprintf("%s 192.0.2.%d", someMAC((n+further)%30), 1+n))
	}
	env := w.sweep(w.at(minute), pairs...)
	env.GetSnapshot().Header.Target = rangeTarget("office", "192.0.2.0/27")
	return env
}

// Whoever has a stolen eye on a network that no other eye sees can say in each sweep that every address has
// another host now. The sweeps are short, and what they change isn't. So the eye pays for that, and it can't
// store more than its allowance is good for, however often it tries. The others go on.
func TestIntegrationAnEyePaysForWhatItChanges(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(t, `UPDATE ranges SET cidr = '192.0.2.0/27' WHERE range_id = 'office'`)
	// It's enough for 300 changes at once, and 60 an hour.
	i := w.ingest(t, Config{EyeBytes: 300 * changeCost, EyeBytesPerHour: 60 * changeCost})
	const bindings = `SELECT count(*) AS a FROM bindings`
	taken := map[string]int{}
	for k := range 100 {
		minute := float64(k * 5)
		taken[bring(t, i, w.post(t, w.sweepOf30(minute, k), w.at(minute+1)))[0]]++
	}
	// The first sweep finds everybody. Each one after that changes 60 things: 30 addresses are taken over, and that
	// has an end and a beginning. In 500 minutes, there's room for 300 + 500 of them, and the last one
	// can go over that by what one sweep changes.
	n := countOf(t, w, bindings)
	if n < 30*(300+400)/60 || n > 30*(1+(300+500)/60+1) {
		t.Errorf("there are %d bindings after 100 sweeps, of which %v", n, taken)
	}
	if taken[string(ReasonPaused)] == 0 || taken["taken"] == 0 {
		t.Errorf("the sweeps: %v, want some dropped", taken)
	}
	w.want(t, "what's noted", `SELECT pool AS a, sum(changes) / 60 >= 11 AS b, sum(changes) / 60 <= 15 AS c FROM eye_usage GROUP BY 1`, " true true")
	if fate := bring(t, i, w.post(t, from("west", w.arp(w.at(499), macA, "203.0.113.9")), w.at(499))); fate[0] != "taken" {
		t.Errorf("another eye: %v", fate)
	}
}

// An honest eye pays little: nothing for what stays as it was, and for a network where everybody gets another
// address after a power cut, far less than what it may send at once. The first time that a device is there is
// free, and so is evidence that comes again.
func TestIntegrationHonestChangesCostLittle(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(t, `UPDATE ranges SET cidr = '192.0.2.0/27' WHERE range_id = 'office'`)
	i := w.ingest(t, Config{})
	const paid = `SELECT coalesce(sum(changes), 0) AS a FROM eye_usage WHERE pool <> 'all heard'`
	first := w.post(t, w.sweepOf30(0, 0), w.at(1))
	bring(t, i, first)
	w.want(t, "the first sweep", paid, "0")
	bring(t, i, w.post(t, w.sweepOf30(30, 0), w.at(31)))
	w.want(t, "the same again", paid, "0")
	cut := w.post(t, w.sweepOf30(60, 7), w.at(61))
	bring(t, i, cut)
	w.want(t, "after a power cut", paid, "60")
	bring(t, i, first, cut, cut)
	w.want(t, "delivered again", paid, "60")
	w.want(t, "what's left", fmt.Sprintf(`SELECT pool AS a, bytes > %d AS b, bytes < %d AS c FROM eye_allowances`, defaultAtOnce-61*changeCost, defaultAtOnce-60*changeCost), " true true")
}

// Changes are paid for by the allowance that what brought them about came under. What a switch says is its
// poller's.
func TestIntegrationWhoPaysForChanges(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	var known []string
	for n := range 8 {
		known = append(known, fmt.Sprintf("%s 192.0.2.%d", someMAC(n), 10+n))
	}
	bring(t, i, w.post(t, w.sweep(w.at(0), known...), w.at(1)))
	usage := func(what string, want ...string) {
		t.Helper()
		w.want(t, what, `SELECT eye_id AS a, pool AS b, sum(changes) AS c FROM eye_usage WHERE changes > 0 GROUP BY 1, 2 ORDER BY 1, 2`, want...)
		w.exec(t, `UPDATE eye_usage SET changes = 0`)
	}
	// Two known devices are overheard at one more address each: one on an interface with a range, and one on
	// another.
	bring(t, i, w.post(t, w.arp(w.at(10), someMAC(0), "192.0.2.100"), w.at(10)), w.post(t, on("vlan99", w.nd(w.at(10), someMAC(1), "2001:db8:9::1")), w.at(10)))
	usage("overheard", "east all heard 2", "east heard 1", "east heard vlan30 1")
	bring(t, i, w.post(t, w.sweep(w.at(30), append(known, someMAC(2)+" 192.0.2.102")...), w.at(31)))
	usage("swept", "east  1")
}

// What a router says about who has which address is paid for by the eye that reads it.
func TestIntegrationWhoPaysForWhatARouterSays(t *testing.T) {
	t.Parallel()
	w, n, i := behindARouter(t, Config{})
	r := n.boxes["router-1"]
	const paid = `SELECT eye_id AS a, pool AS b, sum(changes) AS c FROM eye_usage WHERE changes > 0 GROUP BY 1, 2`
	w.one(t, i, n.read(t, w, w.at(0), "router-1")...)
	w.want(t, "the router's own two addresses", paid, "east  2")
	w.exec(t, `UPDATE eye_usage SET changes = 0`)
	r.cache["198.51.100.10"], r.cache["198.51.100.11"] = farA, farB
	w.one(t, i, only(n.read(t, w, w.at(5), "router-1"), cache)...)
	w.want(t, "hosts that are new", paid)
	r.cache["198.51.100.10"], r.cache["198.51.100.11"] = farB, farA
	w.one(t, i, only(n.read(t, w, w.at(10), "router-1"), cache)...)
	w.want(t, "hosts that have changed places", paid, "east  4")
}

// If an address changes hands all the time, all of that is read again for each message about it. That's paid for
// by whoever has made it up, once it's far more than honest networks have, and by nobody else.
func TestIntegrationReadingItAllAgainCosts(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	used := func(eye string) (bytes int) {
		t.Helper()
		return countOf(t, w, `SELECT round(coalesce(sum(bytes), 0)) AS a FROM eye_usage WHERE eye_id = '`+eye+`' AND pool <> 'all heard'`)
	}
	// Two hosts change places at two addresses every 5 seconds.
	cost := map[int]int{}
	for k := range 161 {
		at := w.at(float64(k) / 12)
		before := used("east")
		bring(t, i, w.post(t, w.sweep(at, someMAC(k%2)+" 192.0.2.10", someMAC((k+1)%2)+" 192.0.2.11"), at))
		cost[k] = used("east") - before
	}
	if cost[98] > cost[10]+100 {
		t.Errorf("with 98 changes before it, a sweep costs %d bytes, and %d with 10", cost[98], cost[10])
	}
	if more := cost[160] - cost[10]; more < 23_000 || more > 25_000 {
		t.Errorf("with 160 changes before it, a sweep costs %d bytes more, want 200 for each of 60 at two addresses", more)
	}
	// Another eye on the same network sees somebody there.
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'office-west', 'hq', 'lan', 'west', 'attached', '192.0.2.0/24', 'vlan30')`)
	before := used("east")
	bring(t, i, w.post(t, from("west", w.arp(w.at(13.5), someMAC(5), "192.0.2.10")), w.at(13.5)))
	if n := used("west"); n == 0 || n > 2000 {
		t.Errorf("another eye paid %d bytes for one message", n)
	}
	if n := used("east") - before; n < 11_000 {
		t.Errorf("who had made it all up paid %d bytes for that", n)
	}
}

// What an interface has changed counts towards the share that it always has. Or whoever has a stolen eye could
// use up the share of each interface with messages alone, and have the changes on top.
func TestIntegrationChangesCountForTheShare(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{EyeBytes: 1000 * changeCost, EyeBytesPerHour: 100 * changeCost})
	bring(t, i, w.post(t, w.arp(w.at(0), macA, "192.0.2.10"), w.at(0)))
	// What all interfaces share is used up. An interface's own share is 50 changes an hour: there's one more for
	// those that nobody knows.
	w.exec(t, `UPDATE eye_allowances SET bytes = 0, filled_at = '`+w.at(600).Format(time.RFC3339)+`' WHERE pool = 'all heard'`)
	hear := func(minute float64, n int) string {
		return bring(t, i, w.post(t, w.nd(w.at(minute), macA, fmt.Sprintf("2001:db8:30::%x", n+1)), w.at(minute)))[0]
	}
	taken := 0
	for n := range 60 {
		if hear(1+float64(n)/60, n) == "taken" {
			taken++
		}
	}
	if taken < 40 || taken > 46 { // each is a change and 1.2 KB
		t.Errorf("%d messages that each change something were let in, want as many as cost the share of an interface", taken)
	}
}

// People hear of an eye that goes on reporting far more changes than its hosts can account for, though each of
// its allowances is enough. They don't of a network of phones on a bad day, of a small one where something
// comes and goes, or of an eye that was cut off and has just delivered a week.
func TestIntegrationANoticeForTooManyChanges(t *testing.T) {
	t.Parallel()
	always := func(int) bool { return true }
	for name, tt := range map[string]struct {
		hosts, changes int            // for each host, in 24 hours or at once
		at             func(int) bool // in which hours, or all of it in one of them
		once           bool
		want           []int // the hours in which people are told
	}{
		"phones that connect 5 times a day, and a power cut": {hosts: 240, changes: 30, at: always},
		"leases of 10 minutes":                               {hosts: 240, changes: 40, at: always},
		"a few hosts that come and go":                       {hosts: 5, changes: 800, at: always},
		"a week that comes at once":                          {hosts: 240, changes: 175, at: func(h int) bool { return h == 10 }, once: true},
		"a week that takes ten hours":                        {hosts: 240, changes: 175 / 10, at: func(h int) bool { return h >= 10 && h < 20 }, once: true},
		// In a day, it takes 6 hours to have 50 for each. The day that ended 36 hours ago has those after 42.
		"made up":              {hosts: 240, changes: 200, at: always, want: []int{42, 66, 90}},
		"a few hosts, made up": {hosts: 5, changes: 2000, at: always, want: []int{48, 72, 96}},
		"made up every 2 days": {hosts: 240, changes: 2000, at: func(h int) bool { return h%48 == 0 }, once: true, want: []int{48, 96}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			now := w.at(0)
			i := w.ingest(t, Config{Now: func() time.Time { return now }})
			var here []string
			for n := range tt.hosts {
				here = append(here, fmt.Sprintf("%s 192.0.2.%d", someMAC(n), 1+n))
			}
			w.deliver(t, i, w.sweep(now, here...))
			start, n := now, tt.hosts*tt.changes
			if !tt.once {
				n /= 24
			}
			var told []int
			for h := range 100 {
				now = start.Add(time.Duration(h) * time.Hour)
				if tt.at(h) {
					// It's half of what the eye looks up, and half of what it overhears.
					for _, pool := range []string{"", "heard vlan30", "all heard"} {
						w.exec(t, `INSERT INTO eye_usage (org_id, eye_id, pool, hour, bytes, changes) VALUES ('acme', 'east', $1, date_trunc('hour', $2::timestamptz), 1, $3)
							ON CONFLICT (org_id, eye_id, pool, hour) DO UPDATE SET changes = EXCLUDED.changes`, pool, now, n/2)
					}
				}
				before := len(overruns(t, w))
				for _, step := range []step{i.forgetUsage, i.noticeChanges} {
					if err := step(t.Context(), "acme", now); err != nil {
						t.Fatal(err)
					}
				}
				if len(overruns(t, w)) > before {
					told = append(told, h)
				}
			}
			if !slices.Equal(told, tt.want) {
				t.Errorf("people were told after these hours: %v, want %v", told, tt.want)
			}
			for _, d := range overruns(t, w) {
				if d.GetKind() != eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_CHANGES || d.GetEyeName() != "East" || d.GetHosts() != uint32(tt.hosts) || d.GetChanges() < 5000 || d.GetEarly() { //nolint:gosec // a few
					t.Errorf("people were told %v", d)
				}
			}
		})
	}
}

// countOf returns the number that a query gives.
func countOf(t *testing.T, w *world, sql string) (n int) {
	t.Helper()
	if _, err := fmt.Sscan(w.query(t, sql)[0], &n); err != nil {
		t.Fatal(err)
	}
	return n
}
