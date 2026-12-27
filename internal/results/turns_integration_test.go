//go:build integration

package results

import (
	"fmt"
	"hash/fnv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// evening is a world in which every job ends by itself, after as long as it takes.
type evening struct {
	*world
	takes  func(device string) time.Duration
	closed map[string]bool // the groups that nobody gets into
	out    map[string]itsJob
	// most is how many jobs were out at once for each site, and jobs how many it got.
	most, jobs map[string]int
}

type itsJob struct {
	device string
	until  time.Time
}

func newEvening(t *testing.T, places int) *evening {
	t.Helper()
	w := newWorld(t, Config{})
	w.exec(`INSERT INTO owned_networks (org_id, cidr) VALUES ('acme', '198.18.0.0/15')`)
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'old', 'Old', 'lan'), ('acme', 'new', 'New', 'lan'), ('acme', 'far', 'Far', 'lan')`)
	w.places("w1", places)
	return &evening{world: w, takes: func(device string) time.Duration { // always the same for a device, between 40 seconds and 2 minutes
		h := fnv.New32()
		_, _ = h.Write([]byte(device))
		return time.Duration(40+h.Sum32()%80) * time.Second
	}, closed: map[string]bool{}, out: map[string]itsJob{}, most: map[string]int{}, jobs: map[string]int{}}
}

// groups are the sites and the networks of the devices that begin with that name.
var groups = map[string][2]string{"old": {"old", "198.18.0.0"}, "new": {"new", "198.19.0.0"}, "far": {"far", "198.18.128.0"}, "cellar": {"old", "198.18.64.0"}}

// has adds devices to a site, each due a second after the one before. The first few of them are new, and go first.
func (e *evening) has(group string, n, news int) {
	e.t.Helper()
	e.hasEvery(group, n, news, time.Second)
}

func (e *evening) hasEvery(group string, n, news int, every time.Duration) {
	e.t.Helper()
	site, net := groups[group][0], groups[group][1]
	e.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, site_id)
		SELECT 'acme', $1 || lpad(n::text, 5, '0'), 1, 'mac', 'active', $2, false, $2, $2, $2, $4 FROM generate_series(1, $3::integer) n`, group, e.now, n, site)
	e.exec(`INSERT INTO addresses (org_id, address_space_id, ip, generation) SELECT 'acme', 'lan', $1::inet + n, 1 FROM generate_series(1, $2::integer) n`, net, n)
	e.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
		SELECT 'acme', $1 || n, 'lan', $2::inet + n, $1 || lpad(n::text, 5, '0'), 1, $3, $3, '30 minutes' FROM generate_series(1, $4::integer) n`, group, net, e.now, n)
	e.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason, goes_first)
		SELECT 'acme', $1 || lpad(n::text, 5, '0'), 'lan', $2::timestamptz + n * $5::interval, 'scheduled', n <= $4 FROM generate_series(1, $3::integer) n`, group, e.now, n, news, every)
}

func homeOf(device string) string { return strings.TrimRight(device, "0123456789") }

// goes has time pass until a moment, or until nobody at a site waits any more or has a job.
func (e *evening) goes(until time.Time, site string) {
	e.t.Helper()
	for {
		e.exec(`UPDATE workers SET checked_at = $1 WHERE checked_at IS NOT NULL`, e.now)
		for _, j := range e.issue() {
			took := e.takes(j.GetDeviceId())
			if e.closed[homeOf(j.GetDeviceId())] {
				took = 2 * time.Second
			}
			e.out[j.GetJobId()] = itsJob{j.GetDeviceId(), e.now.Add(took)}
			e.jobs[homeOf(j.GetDeviceId())]++
		}
		n := map[string]int{}
		for _, o := range e.out {
			n[homeOf(o.device)]++
		}
		for s, n := range n {
			e.most[s] = max(e.most[s], n)
		}
		if site != "" && n[site] == 0 {
			var waits bool
			if err := e.pool.QueryRow(e.t.Context(), `SELECT EXISTS (SELECT 1 FROM enrichment_schedule WHERE starts_with(device_id, $1) AND finished_at IS NULL)`, site).Scan(&waits); err != nil {
				e.t.Fatal(err)
			}
			if !waits {
				return
			}
		}
		next := e.now.Add(time.Minute)
		for _, o := range e.out {
			if o.until.Before(next) {
				next = o.until
			}
		}
		if next.After(until) {
			e.now = until
			return
		}
		e.now = next
		for id, o := range e.out {
			if o.until.After(e.now) {
				continue
			}
			delete(e.out, id)
			outcome, again := "complete", 24*time.Hour
			if e.closed[homeOf(o.device)] {
				outcome, again = "refused", refusedWait
			}
			e.exec(`UPDATE enrichment_jobs SET finished_at = $2, outcome = $3, worker_id = 'w1' WHERE job_id = $1`, id, e.now, outcome)
			e.exec(`UPDATE enrichment_schedule SET finished_at = CASE WHEN $4 = 'complete' THEN $2::timestamptz END, issued_at = CASE WHEN $4 = 'complete' THEN issued_at END, due_at = $3, outcome = $4, goes_first = false WHERE device_id = $1`, o.device, e.now, e.now.Add(again), outcome)
		}
	}
}

// through says how long it takes until a site is through.
func (e *evening) through(site string) time.Duration {
	e.t.Helper()
	began := e.now
	e.goes(e.now.Add(48*time.Hour), site)
	return e.now.Sub(began)
}

// A site with more than a thousand devices is added, and all of them are due at once. The daily scans of the other site begin a little later. They
// stood still for two hours, until the new site was through.
func TestIntegrationABigSiteIsAdded(t *testing.T) {
	t.Parallel()
	alone := newEvening(t, 4)
	alone.has("old", 230, 0)
	needs := alone.through("old")

	e := newEvening(t, 4)
	e.has("new", 1290, 100)
	e.goes(e.now.Add(18*time.Minute), "")
	if e.most["new"] != 4 {
		t.Errorf("as long as only the new site has work, it gets %d places, want all 4", e.most["new"])
	}
	e.has("old", 230, 0)
	before := e.jobs["new"]
	took := e.through("old")
	t.Logf("alone %v, beside the other one %v, which got %d jobs meanwhile", needs, took, e.jobs["new"]-before)
	if took > 2*needs {
		t.Errorf("the old site's scans took %v, and %v if it's alone", took, needs)
	}
	if got := e.jobs["new"] - before; got < 200 {
		t.Errorf("the new site only got %d jobs meanwhile", got)
	}
}

func TestIntegrationSitesTakeTurns(t *testing.T) {
	t.Parallel()
	const long = 30 * time.Minute
	each := func(site string, d time.Duration) func(*evening) {
		return func(e *evening) {
			short := e.takes
			e.takes = func(device string) time.Duration {
				if homeOf(device) == site {
					return d
				}
				return short(device)
			}
		}
	}
	for name, tt := range map[string]struct {
		places   int
		old, new int
		how      func(*evening)
		most     float64       // how many times as long as alone the old site takes
		first    time.Duration // and what's added to that by waiting for places: nobody's job is interrupted
		others   int           // how many jobs the new one gets meanwhile, at least
		atMost   int           // and at most, or 0
	}{
		"ten devices beside many":             {places: 4, old: 10, new: 400, most: 2, others: 6},
		"many beside ten":                     {places: 4, old: 150, new: 10, most: 1.2, others: 10},
		"the other one's scans take long":     {places: 4, old: 60, new: 40, how: each("new", long), most: 2, first: long, others: 2},
		"so do its own":                       {places: 4, old: 12, new: 300, how: each("old", long), most: 2, first: 10 * time.Minute, others: 100},
		"one place":                           {places: 1, old: 40, new: 200, most: 2, others: 20},
		"one place, and the others take long": {places: 1, old: 60, new: 40, how: each("new", long), most: 2, first: long, others: 2},
		"nobody gets into the other one":      {places: 4, old: 60, new: 400, how: func(e *evening) { e.closed["new"] = true }, most: 1.2, others: 6, atMost: 100},
		"nor with one place":                  {places: 1, old: 60, new: 400, how: func(e *evening) { e.closed["new"] = true }, most: 1.2, others: 10, atMost: 100},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var needs [2]time.Duration
			var got int
			for i := range needs {
				e := newEvening(t, tt.places)
				if tt.how != nil {
					tt.how(e)
				}
				if i == 1 {
					e.has("new", tt.new, 0)
					e.step(5 * time.Minute)
				}
				e.has("old", tt.old, 0)
				needs[i], got = e.through("old"), e.jobs["new"]
			}
			t.Logf("alone %v, beside the other one %v, which got %d jobs", needs[0], needs[1], got)
			if float64(needs[1]-tt.first) > tt.most*float64(needs[0]) {
				t.Errorf("it took %v, and %v alone", needs[1], needs[0])
			}
			if got < tt.others || tt.atMost > 0 && got > tt.atMost {
				t.Errorf("the other one got %d jobs", got)
			}
		})
	}
}

// Once somebody gets into a site again, it has its turns like any other.
func TestIntegrationAClosedSiteOpens(t *testing.T) {
	t.Parallel()
	e := newEvening(t, 4)
	e.closed["new"] = true
	e.has("new", 300, 0)
	e.has("old", 900, 0)
	e.goes(e.now.Add(time.Hour), "")
	delete(e.closed, "new")
	e.goes(e.now.Add(10*time.Minute), "")
	before, old := e.jobs["new"], e.jobs["old"]
	e.goes(e.now.Add(time.Hour), "")
	if was, is := e.jobs["old"]-old, e.jobs["new"]-before; was < 30 || is < 30 || is*10 < was*8 || was*10 < is*8 {
		t.Errorf("in the hour after that, it got %d jobs, and the other one %d", is, was)
	}
}

// What a person asks for doesn't wait for any site's turn.
func TestIntegrationAskedForAtABusySite(t *testing.T) {
	t.Parallel()
	for _, site := range []string{"old", "new"} {
		e := newEvening(t, 4)
		e.has("new", 200, 40)
		e.has("old", 200, 0)
		e.goes(e.now.Add(20*time.Minute), "")
		id := site + "00199"
		e.exec(`UPDATE enrichment_schedule SET reason = 'requested', asked_at = $2, due_at = $2 WHERE device_id = $1`, id, e.now)
		n := e.jobs["old"] + e.jobs["new"]
		is := false
		for range 200 {
			if err := e.pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM enrichment_jobs WHERE device_id = $1)`, id).Scan(&is); err != nil {
				t.Fatal(err)
			}
			if is {
				break
			}
			e.goes(e.now.Add(5*time.Second), "")
		}
		if !is {
			t.Errorf("somebody waits for a device at the %s site, and it never gets a job", site)
		}
		if got := e.jobs["old"] + e.jobs["new"] - n; got > 3 { // every fifth goes by age, and two can end in the same few seconds
			t.Errorf("somebody waits for a device at the %s site, and its job was number %d", site, got)
		}
	}
}

// One worker is only for the big site, and the other one for both.
func TestIntegrationTurnsWithTwoWorkers(t *testing.T) {
	t.Parallel()
	e := newEvening(t, 0)
	e.exec(`DELETE FROM worker_address_spaces WHERE worker_id = 'w1'`)
	e.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'e1', 'old', 'Eye', 'lan')`)
	e.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'r1', 'old', 'lan', 'e1', 'attached', '198.18.0.0/16', 'eth0'), ('acme', 'r2', 'new', 'lan', 'e1', 'attached', '198.19.0.0/16', 'eth1')`)
	e.worker("one", "new")
	e.worker("both", "new", "old")
	e.places("one", 3)
	e.places("both", 3)
	e.has("new", 500, 0)
	e.step(5 * time.Minute)
	e.has("old", 60, 0)
	took := e.through("old")
	if e.most["old"] > 3 {
		t.Errorf("%d jobs were out for the old site, whose worker has 3 places", e.most["old"])
	}
	if n := e.jobs["new"]; n < 50 || n > 110 { // about as many as the old one, or it keeps the worker for both from it
		t.Errorf("until the old site was through, after %v, the new one got %d jobs", took, n)
	}
}

// Two sites wait all the time, and one of them has scans that take long. With one place, each gets half of the time, whoever else comes and goes.
func TestIntegrationWhatIsOwedStays(t *testing.T) {
	t.Parallel()
	const long = 30 * time.Minute
	for name, tt := range map[string]struct {
		every time.Duration // when the old site's devices are due, one after the other
		third func(*evening)
	}{
		"a third site that nobody gets into": {every: time.Second, third: func(e *evening) {
			e.closed["far"] = true
			e.has("far", 200, 0)
		}},
		"a third one, where somebody is due now and then": {every: time.Second, third: func(e *evening) { e.hasEvery("far", 60, 0, 7*time.Minute) }},
		"one after the other":                             {every: time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEvening(t, 1)
			short := e.takes
			e.takes = func(device string) time.Duration {
				if homeOf(device) == "new" {
					return long
				}
				return short(device)
			}
			e.has("new", 60, 0)
			if tt.third != nil {
				tt.third(e)
			}
			e.step(time.Minute)
			e.hasEvery("old", 400, 0, tt.every)
			began := e.now
			e.goes(e.now.Add(6*time.Hour), "")
			var had [2]time.Duration
			for i, group := range []string{"old", "new"} {
				if err := e.pool.QueryRow(t.Context(), `SELECT coalesce(sum(coalesce(finished_at, $2) - greatest(issued_at, $3)), '0') FROM enrichment_jobs WHERE starts_with(device_id, $1) AND coalesce(finished_at, $2) > $3`, group, e.now, began).Scan(&had[i]); err != nil {
					t.Fatal(err)
				}
			}
			t.Logf("in %v, the old site had the place for %v, and the one with long scans for %v", e.now.Sub(began), had[0], had[1])
			if had[0]+long+5*time.Minute < had[1] || had[1]+long+5*time.Minute < had[0] {
				t.Errorf("the old site had the place for %v, and the other one for %v", had[0], had[1])
			}
		})
	}
}

// Nobody gets into one of a site's networks. The site's others go on as if that one weren't there, and it's tried now and then.
func TestIntegrationOneNetworkIsClosed(t *testing.T) {
	t.Parallel()
	alone := newEvening(t, 4)
	alone.has("old", 60, 0)
	needs := alone.through("old")

	e := newEvening(t, 4)
	e.closed["cellar"] = true
	e.has("cellar", 250, 0)
	e.has("new", 400, 0)
	e.step(5 * time.Minute)
	e.has("old", 60, 0)
	took := e.through("old")
	t.Logf("alone %v, beside a closed network and another site %v; %d tries, and %d jobs at the other one", needs, took, e.jobs["cellar"], e.jobs["new"])
	if took > 2*needs {
		t.Errorf("it took %v, and %v alone", took, needs)
	}
	if n := e.jobs["cellar"]; n < 10 || n > 60 { // five in a row, for some that were out by then, and one every two minutes
		t.Errorf("there were %d tries at the closed network", n)
	}
	if e.jobs["new"] < 40 {
		t.Errorf("the other site only got %d jobs", e.jobs["new"])
	}
}

// Somebody else has the line of the device that's next, such as ingest. There's a place, so the one after it gets it.
func TestIntegrationWhoeverIsNextIsLocked(t *testing.T) {
	t.Parallel()
	for _, n := range []int{1, 30} { // more than are looked at each time
		w := newWorld(t, Config{})
		w.places("w1", 1)
		w.many("d", n+1)
		tx, err := w.pool.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(t.Context(), `SELECT FROM enrichment_schedule WHERE device_id < $1 FOR UPDATE`, fmt.Sprintf("d%02d", n)); err != nil {
			t.Fatal(err)
		}
		if got, want := names(w.issue()), fmt.Sprintf("d%02d", n); got != want {
			t.Errorf("%d are locked, and %q got a job, want %s", n, got, want)
		}
		if err := tx.Rollback(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

// Jobs that were lost long ago stay in the table for a week. A round doesn't read them.
func TestIntegrationLostJobsArentRead(t *testing.T) {
	t.Parallel()
	e := newEvening(t, 4)
	e.has("old", 10, 0)
	e.has("new", 10, 0)
	e.exec(`INSERT INTO enrichment_jobs (org_id, job_id, device_id, address_space_id, issued_at, start_before, job, lost_at)
		SELECT 'acme', 'lost' || n, CASE WHEN n % 2 = 0 THEN 'old00001' ELSE 'new00001' END, 'lan', $1::timestamptz - interval '96 hours' - n * interval '2 seconds', $1::timestamptz - interval '95 hours' - n * interval '2 seconds', '', $1::timestamptz - interval '94 hours' - n * interval '2 seconds'
		FROM generate_series(1, 100000) n`, e.now)
	e.step(time.Minute)
	e.places("w1", 4)
	e.analyze()
	var wait []string
	var read int
	if err := pgx.BeginFunc(t.Context(), dbtest.AppOf(e.pool), func(tx pgx.Tx) error {
		if _, err := e.r.issueFor(t.Context(), tx, "acme", &wait); err != nil {
			return err
		}
		return tx.QueryRow(t.Context(), `SELECT seq_tup_read + coalesce(idx_tup_fetch, 0) FROM pg_stat_xact_user_tables WHERE relname = 'enrichment_jobs'`).Scan(&read)
	}); err != nil {
		t.Fatal(err)
	}
	e.want("the jobs", `SELECT count(*) FROM enrichment_jobs WHERE issued_at = '`+e.now.Format(time.RFC3339)+`'`, "3")
	if read > 200 {
		t.Errorf("the round has read %d jobs", read)
	}
}

// After an upgrade, the version before can still be running for a moment. It doesn't say at which site its jobs are.
func TestIntegrationTurnsWithJobsOfTheVersionBefore(t *testing.T) {
	t.Parallel()
	e := newEvening(t, 4)
	e.has("new", 50, 0)
	e.step(10 * time.Second)
	if n := len(e.issue()); n != 3 {
		t.Fatalf("%d jobs are out, want 3", n)
	}
	e.exec(`UPDATE enrichment_jobs SET waited_since = NULL, turn_site = NULL, network = NULL`)
	e.has("old", 50, 0)
	e.step(20 * time.Second)
	e.exec(`UPDATE enrichment_jobs SET finished_at = $1, outcome = 'complete' WHERE job_id = (SELECT min(job_id) FROM enrichment_jobs)`, e.now)
	e.places("w1", 4)
	if got := names(e.issue()); got != "old00001" {
		t.Errorf("the new site has two jobs out, and %q is next", got)
	}
}
