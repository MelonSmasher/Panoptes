//go:build integration

package results

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// twoSites is a world with an address space that spans the sites harbor (192.0.2.0/24) and mill (198.51.100.0/24, and 192.0.2.128/28 within
// harbor's). w1 has no sites, east is for harbor, and west for mill.
func twoSites(t *testing.T) *world {
	t.Helper()
	w := newWorld(t, Config{})
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'harbor', 'Harbor', 'lan'), ('acme', 'mill', 'Mill', 'lan'), ('acme', 'depot', 'Depot', 'lan')`)
	w.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'e1', 'harbor', 'Eye', 'lan')`)
	w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'r1', 'harbor', 'lan', 'e1', 'attached', '192.0.2.0/24', 'eth0'), ('acme', 'r2', 'mill', 'lan', 'e1', 'attached', '192.0.2.128/28', 'eth1'),
		('acme', 'r3', 'mill', 'lan', 'e1', 'attached', '198.51.100.0/24', 'eth2')`)
	w.worker("east", "harbor")
	w.worker("west", "mill")
	w.places("w1", 50)
	w.exec(`UPDATE worker_keys SET enrolled_at = $1 WHERE worker_id = 'w1'`, w.now.Add(-24*time.Hour))
	return w
}

// worker adds one for the address space lan that's there, and maybe only for some sites.
func (w *world) worker(id string, sites ...string) {
	w.t.Helper()
	w.exec(`INSERT INTO workers (org_id, worker_id, name, places, checked_at, knows_sites) VALUES ('acme', $1, $1, 50, $2, true)`, id, w.now)
	w.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', $1, 'lan')`, id)
	w.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey, enrolled_at) VALUES ('acme', $1, 'U' || rpad(upper(translate($1, '0123456789', 'BCDEFGHIJK')), 55, 'A'), $2)`, id, w.now.Add(-24*time.Hour))
	w.exec(`INSERT INTO worker_sites (org_id, worker_id, site_id) SELECT 'acme', $1, unnest($2::text[])`, id, sites)
}

// comesTo adds a device with an address that's due.
func (w *world) comesTo(id, ip string) {
	w.t.Helper()
	w.device(id)
	w.bind(id, "lan", ip)
	w.dueNow(id)
}

func (w *world) dueNow(id string) {
	w.t.Helper()
	w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason, goes_first) VALUES ('acme', $1, 'lan', $2, 'scheduled', false)
		ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE SET due_at = $2, finished_at = greatest(enrichment_schedule.issued_at, $2)`, id, w.now)
}

// goTo issues jobs, and writes out where they go, such as "a=harbor b=".
func (w *world) goTo() string {
	w.t.Helper()
	var out []string
	for _, j := range w.issue() {
		out = append(out, j.GetDeviceId()+"="+j.GetForSiteId())
	}
	return strings.Join(out, " ")
}

// analyze has the database make its statistics, as it does by itself after a while. Only the owner may ask for that.
func (w *world) analyze() {
	w.t.Helper()
	owner, err := pgx.Connect(w.t.Context(), w.ownerURL)
	if err != nil {
		w.t.Fatal(err)
	}
	defer func() { _ = owner.Close(context.WithoutCancel(w.t.Context())) }()
	if _, err := owner.Exec(w.t.Context(), `ANALYZE`); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) heard(workers ...string) {
	w.t.Helper()
	w.exec(`UPDATE workers SET checked_at = $1 WHERE worker_id = ANY ($2)`, w.now, workers)
}

// Each device goes to its site's own worker, to one without sites if the site has none, and never to another site's.
func TestIntegrationWorkersBySite(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.comesTo("a", "192.0.2.10")
	w.comesTo("b", "198.51.100.10")
	w.comesTo("c", "192.0.2.130")  // the smaller range counts
	w.comesTo("d", "203.0.113.10") // in no range, and nobody knows more
	w.comesTo("e", "203.0.113.11")
	w.exec(`UPDATE devices SET site_id = 'harbor' WHERE device_id = 'e'`) // an eye there has reported it
	w.comesTo("f", "203.0.113.12")
	w.exec(`UPDATE devices SET site_id = 'depot' WHERE device_id = 'f'`)
	if got := w.goTo(); got != "a=harbor b=mill c=mill d= e=harbor f=" {
		t.Errorf("the jobs go to %q", got)
	}
	w.want("on the bus", `SELECT count(*) FROM outbox WHERE subject LIKE 'enrich.%'`, "0") // goTo has taken them

	// With addresses at two sites, it's the one that its page says.
	w.comesTo("g", "192.0.2.20")
	w.bind("g", "lan", "198.51.100.20")
	w.exec(`UPDATE devices SET site_id = 'harbor' WHERE device_id = 'g'`)
	if got := w.goTo(); got != "g=harbor" {
		t.Errorf("a device at two sites goes to %q", got)
	}

	// A worker from before doesn't know about sites, so it's as if it had none.
	w.exec(`UPDATE workers SET knows_sites = false WHERE worker_id = 'east'`)
	w.comesTo("h", "192.0.2.30")
	if got := w.goTo(); got != "h=" {
		t.Errorf("with a worker from before, it goes to %q", got)
	}
}

// The jobs carry their site on the bus, where only its own workers read.
func TestIntegrationASitesJobsOnTheBus(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.comesTo("a", "192.0.2.10")
	w.comesTo("d", "203.0.113.10")
	if err := w.r.issue(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.want("the subjects", `SELECT subject FROM outbox WHERE subject LIKE 'enrich.%' ORDER BY 1`, "enrich.acme.lan.d", "enrich.acme.lan=harbor.a")
}

// A site whose worker is away waits for it, and after an hour goes to those without sites, but never to another site's.
func TestIntegrationASitesWorkerIsAway(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	scan := func() Scan {
		t.Helper()
		list, err := Scans(t.Context(), w.pool, "acme", "a", w.now)
		if err != nil || len(list) != 1 {
			t.Fatal(list, err)
		}
		return list[0]
	}
	w.comesTo("a", "192.0.2.10")
	if s := scan(); s.State != Planned || !s.AwaySince.IsZero() {
		t.Errorf("while its worker is there: %+v", s)
	}
	last := w.now
	for _, step := range []struct {
		after time.Duration
		want  string
	}{{3 * time.Minute, ""}, {50 * time.Minute, ""}, {8 * time.Minute, "a="}} {
		w.step(step.after)
		w.heard("w1", "west")
		if s := scan(); step.want == "" && (s.State != Planned || s.AwayName != "east" || !s.AwaySince.Equal(last)) {
			t.Errorf("%s after its worker was heard: %+v", w.now.Sub(last), s)
		}
		if got := w.goTo(); got != step.want {
			t.Errorf("%s after its worker was heard, jobs go to %q, want %q", w.now.Sub(last), got, step.want)
		}
	}

	// Without anybody else, it waits, however long that takes.
	w.exec(`DELETE FROM worker_address_spaces WHERE worker_id = 'w1'`)
	w.comesTo("b", "192.0.2.11")
	w.step(5 * time.Hour)
	w.heard("west")
	if got := w.goTo(); got != "" {
		t.Errorf("another site's worker gets %q", got)
	}
	if s := scan(); s.State == NoWorker {
		t.Errorf("there's a worker, and it's away: %+v", s)
	}
	w.heard("east")
	if got := w.goTo(); got != "a=harbor b=harbor" { // nobody has said how the look at a went, so it's its turn again
		t.Errorf("once it's back, jobs go to %q", got)
	}
}

// The center itself was away for longer than an hour, and the site's worker needs longer than the others to be back. That's no reason to step in.
func TestIntegrationTheCenterWasAway(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.comesTo("a", "192.0.2.10")
	w.step(70 * time.Minute)
	w.heard("w1")
	w.exec(`UPDATE workers SET joined_at = $1 WHERE worker_id = 'w1'`, w.now) // as the enrollment endpoint does after a break
	for range 5 {
		if got := w.goTo(); got != "" {
			t.Fatalf("a worker without sites gets %q", got)
		}
		w.step(10 * time.Minute)
		w.heard("w1")
	}
	w.heard("east")
	if got := w.goTo(); got != "a=harbor" {
		t.Errorf("once its own is back, it goes to %q", got)
	}

	// If it doesn't come back at all, the hour runs from when somebody could have heard it.
	w.again("a")
	w.step(70 * time.Minute)
	w.heard("w1")
	if got := w.goTo(); got != "a=" {
		t.Errorf("an hour later, it goes to %q", got)
	}
}

// A worker without sites has stepped in. Then it's away for a few minutes itself, or the center is. That doesn't bring the site's own back, so it goes
// on at once, until one of those is heard.
func TestIntegrationAStandInStays(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.comesTo("a", "192.0.2.10")
	w.step(70 * time.Minute)
	w.heard("w1")
	if got := w.goTo(); got != "a=" {
		t.Fatalf("after an hour, it goes to %q", got)
	}
	// joins is what the enrollment endpoint notes down when a worker is there again.
	joins := func() {
		t.Helper()
		w.exec(`UPDATE workers SET steady_until = CASE WHEN checked_at - coalesce(joined_at, '2000-01-01') >= interval '1 hour' THEN checked_at ELSE steady_until END, joined_at = $1, checked_at = $1 WHERE worker_id = 'w1'`, w.now)
	}
	for range 3 { // the second break comes before an hour is over
		w.again("a")
		w.step(10 * time.Minute)
		joins()
		if got := w.goTo(); got != "a=" {
			t.Fatalf("after a break of ten minutes, it goes to %q", got)
		}
	}
	// The database has the same rule for whoever asks it.
	charge := func(what, id string) {
		t.Helper()
		w.want(what, `SELECT worker_id FROM scan_workers('acme', 'lan', 'harbor', '`+w.now.Format(time.RFC3339Nano)+`')`, id)
	}
	charge("after the breaks", "w1")
	w.heard("east")
	w.again("a")
	if got := w.goTo(); got != "a=harbor" {
		t.Fatalf("once its own is back, it goes to %q", got)
	}
	charge("once its own is back", "east")

	// What was before that doesn't count for the next time.
	w.again("a")
	w.step(70 * time.Minute)
	joins()
	if got := w.goTo(); got != "" {
		t.Errorf("nobody was there for an hour without its own, and it goes to %q", got)
	}
	charge("nobody was there for an hour without its own", "east")
	w.step(time.Hour)
	w.heard("w1")
	if got := w.goTo(); got != "a=" {
		t.Errorf("an hour later, it goes to %q", got)
	}
}

// Its site gets a worker of its own while the job is at one without sites, which could be at the other site.
func TestIntegrationASiteGetsItsWorker(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.exec(`DELETE FROM worker_sites WHERE worker_id = 'east'`)
	w.comesTo("a", "192.0.2.10")
	w.comesTo("d", "203.0.113.10")
	if got := w.goTo(); got != "a= d=" {
		t.Fatal(got)
	}
	w.exec(`INSERT INTO worker_sites VALUES ('acme', 'east', 'harbor')`)
	w.clean()
	w.want("taken back", `SELECT device_id, recalled FROM enrichment_jobs ORDER BY 1`, "a true", "d false")
	w.step(live + time.Second)
	w.heard("w1", "east", "west")
	if got := w.goTo(); got != "a=harbor" {
		t.Errorf("then it goes to %q", got)
	}
}

// One site can have as many devices waiting as it wants, and the other one's go on.
func TestIntegrationASiteDoesntHoldUpTheOther(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.places("east", 2)
	w.places("west", 2)
	for i := range 60 {
		w.comesTo(fmt.Sprintf("a%02d", i), fmt.Sprintf("192.0.2.%d", 10+i))
	}
	w.step(time.Second)
	w.comesTo("b", "198.51.100.10")
	if got := w.goTo(); got != "a00=harbor b=mill" {
		t.Errorf("the jobs are %q", got)
	}
	w.step(30 * time.Minute)
	w.heard("w1", "west") // nobody does those at harbor
	w.comesTo("c", "198.51.100.11")
	if got := w.goTo(); got != "" { // west has two places, and one is kept for new devices
		t.Errorf("the jobs are %q", got)
	}
	w.exec(`UPDATE enrichment_jobs SET finished_at = $1, outcome = 'complete' WHERE device_id = 'b'`, w.now)
	if got := w.goTo(); got != "c=mill" {
		t.Errorf("the jobs are %q", got)
	}
}

// A worker gets other sites while jobs are on their way to it. Those are taken back, and done by whoever has the site now. That's neither a
// look nor somebody who has cancelled one.
func TestIntegrationASitesJobIsTakenBack(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.comesTo("a", "192.0.2.10")
	w.comesTo("b", "198.51.100.10")
	if got := w.goTo(); got != "a=harbor b=mill" {
		t.Fatal(got)
	}
	w.clean()
	w.want("while it's right", `SELECT count(*) FROM enrichment_jobs WHERE recalled`, "0")
	w.exec(`DELETE FROM worker_sites WHERE worker_id = 'east'`)
	w.exec(`INSERT INTO worker_sites VALUES ('acme', 'east', 'depot')`)
	w.step(time.Minute)
	w.heard("w1", "east", "west")
	w.clean()
	w.want("taken back", `SELECT device_id, recalled, cancelled_at IS NOT NULL FROM enrichment_jobs ORDER BY 1`, "a true true", "b false false")
	list, err := Scans(t.Context(), w.pool, "acme", "a", w.now)
	if err != nil || list[0].Cancelled || list[0].State != Underway {
		t.Errorf("its page says %+v, %v", list, err)
	}
	if got := w.goTo(); got != "" {
		t.Errorf("there are two at once: %q", got) // the worker may still be at it
	}
	w.step(live + time.Second)
	w.heard("w1", "east", "west")
	if got := w.goTo(); got != "a=" {
		t.Errorf("afterwards, it goes to %q", got)
	}
	w.want("what counts", `SELECT short_looks, refused_looks, finished_at IS NULL, cancelled FROM enrichment_schedule WHERE device_id = 'a'`, "0 0 true false")
}

// Its worker was at it when it was taken back, and says that it ended.
func TestIntegrationASitesJobEndsAfterThat(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.comesTo("a", "192.0.2.10")
	j := w.issue()[0]
	w.exec(`DELETE FROM worker_sites WHERE worker_id = 'east'`)
	w.step(time.Second)
	w.exec(`INSERT INTO worker_sites VALUES ('acme', 'east', 'depot')`)
	w.clean()
	w.step(20 * time.Second)
	end := w.found(j, 0, enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT, ports{22: ssh("9.6")}, nil, nil)
	end.WorkerID = "east"
	w.apply(end)
	w.want("the schedule", `SELECT cancelled, outcome, short_looks FROM enrichment_schedule WHERE device_id = 'a'`, "false cut_short 0")
	if got := w.goTo(); got != "a=" {
		t.Errorf("next, it goes to %q", got)
	}
}

// Its worker had tried everything by the time it could have heard that the job was taken back. That's a look like any other.
func TestIntegrationASitesJobWasDoneByThen(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.comesTo("a", "192.0.2.10")
	j := w.issue()[0]
	w.exec(`DELETE FROM worker_sites WHERE worker_id = 'east'`)
	w.exec(`INSERT INTO worker_sites VALUES ('acme', 'east', 'depot')`)
	w.step(time.Second)
	w.clean()
	w.step(10 * time.Second)
	end := w.found(j, 0, enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE, ports{22: ssh("9.6")}, nil, nil)
	end.WorkerID = "east"
	w.apply(end)
	w.want("the schedule", `SELECT cancelled, outcome, asked_at IS NULL FROM enrichment_schedule WHERE device_id = 'a'`, "false complete true")
	w.step(5 * time.Minute)
	w.heard("w1", "east", "west")
	if got := w.goTo(); got != "" {
		t.Errorf("it's scanned again right away: %q", got)
	}
}

// The scheduler and the database say the same about who scans a device, whoever the workers are.
func TestIntegrationWhoScansWhere(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'x', 'X', 'lan'), ('acme', 'y', 'Y', 'lan')`)
	w.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'dmz', 'DMZ') ON CONFLICT DO NOTHING`)
	rnd := rand.New(rand.NewPCG(7, 7)) //nolint:gosec // a test
	for round := range 60 {
		w.exec(`DELETE FROM worker_sites`)
		w.exec(`DELETE FROM worker_address_spaces`)
		w.exec(`DELETE FROM worker_keys`)
		w.exec(`DELETE FROM workers`)
		var about []string
		for i := range rnd.IntN(5) {
			id := fmt.Sprintf("n%d", i)
			var sites []string
			for _, s := range []string{"x", "y"} {
				if rnd.IntN(3) == 0 {
					sites = append(sites, s)
				}
			}
			w.worker(id, sites...)
			ago := []time.Duration{0, 10 * time.Minute, 2 * time.Hour}[rnd.IntN(3)]
			knows, revoked, waits, never := rnd.IntN(5) > 0, rnd.IntN(6) == 0, rnd.IntN(6) == 0, rnd.IntN(6) == 0
			since := []time.Duration{10 * time.Minute, 5 * time.Hour}[rnd.IntN(2)]
			before := []any{nil, w.now.Add(-30 * time.Minute), w.now.Add(-90 * time.Minute)}[rnd.IntN(3)]
			w.exec(`UPDATE workers SET checked_at = $2, knows_sites = $3, joined_at = $4, waits_for_guard = CASE WHEN $5 THEN 'gone' ELSE '' END, steady_until = $6 WHERE worker_id = $1`, id, w.now.Add(-ago), knows, w.now.Add(-since), waits, before)
			if never {
				w.exec(`UPDATE workers SET checked_at = NULL, knows_sites = false, joined_at = NULL WHERE worker_id = $1`, id)
			}
			if in := rnd.IntN(3); in > 0 { // in both, or only in the other one
				w.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', $1, 'dmz')`, id)
				w.exec(`DELETE FROM worker_address_spaces WHERE worker_id = $1 AND address_space_id = 'lan' AND $2`, id, in == 2)
			}
			w.exec(`UPDATE worker_keys SET revoked_at = CASE WHEN $2 THEN now() END WHERE worker_id = $1`, id, revoked)
			about = append(about, fmt.Sprintf("%s %v ago %s since %s before %v knows %v revoked %v waits %v never %v", id, sites, ago, since, before, knows, revoked, waits, never))
		}
		list, err := loadCrew(t.Context(), w.pool, "acme", w.now)
		if err != nil {
			t.Fatal(err)
		}
		who, err := InCharge(t.Context(), w.pool, "acme", w.now)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 6 {
			site, space := []string{"x", "y", ""}[i%3], []string{"lan", "dmz"}[i/3]
			rows, _ := w.pool.Query(t.Context(), `SELECT worker_id FROM scan_workers('acme', $3, nullif($1, ''), $2) ORDER BY 1`, site, w.now, space)
			said, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				t.Fatal(err)
			}
			l, ok := list.laneOf(space, site, w.now)
			var would []string
			for _, m := range list {
				if slices.Contains(m.spaces, space) && (l.site == "" && len(m.sites) == 0 || l.site != "" && slices.Contains(m.sites, l.site)) {
					would = append(would, m.id)
				}
			}
			if !slices.Equal(said, would) {
				t.Errorf("round %d, site %q: the database says %v, and the scheduler %v (%v, %v)\n%s", round, site, said, would, l, ok, strings.Join(about, "\n"))
			}
			if ok && l.site != "" && !list.serves(l, w.now) {
				t.Errorf("round %d: jobs go to %v, and are taken back right away", round, l)
			}
			if got := who(space, site); !slices.Equal(got, said) {
				t.Errorf("round %d, %s, site %q: the page says %v, and the database %v\n%s", round, space, site, got, said, strings.Join(about, "\n"))
			}
		}
	}
}

// What people see of it, site by site.
func TestIntegrationScansBySite(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	for _, d := range []struct{ id, ip, site string }{{"a", "192.0.2.10", "harbor"}, {"b", "192.0.2.11", "harbor"}, {"c", "198.51.100.10", "mill"}, {"d", "203.0.113.10", ""}, {"off", "192.0.2.12", "harbor"}} {
		w.comesTo(d.id, d.ip)
		w.exec(`UPDATE devices SET site_id = nullif($2, '') WHERE device_id = $1`, d.id, d.site)
	}
	w.exec(`INSERT INTO enrichment_settings (org_id, device_id, off, profile) VALUES ('acme', 'off', true, 'default')`)
	by := map[string]string{"a": "east", "c": "west", "d": "w1"}
	for _, j := range w.issue() {
		if worker := by[j.GetDeviceId()]; worker != "" {
			res := w.found(j, 0, enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE, ports{22: ssh("9.6")}, nil, nil)
			res.WorkerID = worker
			w.apply(res)
		}
	}
	w.step(3 * time.Minute)
	w.heard("w1", "west")
	w.dueNow("c")
	said := func() (out []string) {
		t.Helper()
		list, err := ScansBySite(t.Context(), w.pool, "acme", w.now)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range list {
			slices.Sort(s.InCharge)
			line := fmt.Sprintf("%s: %d devices, %d scanned, %d waiting, %d underway, by %v, own %v %v", s.SiteName, s.Devices, s.Scanned, s.Waiting, s.Underway, s.ByWorker, s.Own, s.InCharge)
			if !s.OwnSilentSince.IsZero() {
				line += fmt.Sprintf(", silent for %s", w.now.Sub(s.OwnSilentSince))
			}
			if !s.WaitingSince.IsZero() {
				line += fmt.Sprintf(", waits for %s", w.now.Sub(s.WaitingSince))
			}
			out = append(out, line)
		}
		return out
	}
	// Somebody has switched one off since it was scanned.
	w.comesTo("gone", "192.0.2.13")
	w.exec(`UPDATE devices SET site_id = 'harbor' WHERE device_id = 'gone'`)
	w.exec(`INSERT INTO enrichment_jobs (org_id, job_id, device_id, address_space_id, issued_at, start_before, job, finished_at, outcome, worker_id)
		SELECT org_id, 'gone', 'gone', address_space_id, issued_at, start_before, job, finished_at, outcome, 'east' FROM enrichment_jobs WHERE device_id = 'a'`)
	w.exec(`INSERT INTO enrichment_settings (org_id, device_id, off, profile) VALUES ('acme', 'gone', true, 'default')`)
	want := []string{
		"Depot: 0 devices, 0 scanned, 0 waiting, 0 underway, by [], own false [w1]",
		"Harbor: 2 devices, 1 scanned, 0 waiting, 1 underway, by [{east 1}], own true [east], silent for 3m0s",
		"Mill: 1 devices, 1 scanned, 1 waiting, 0 underway, by [{west 1}], own true [west], waits for 0s",
		": 1 devices, 1 scanned, 0 waiting, 0 underway, by [{w1 1}], own false [w1]",
	}
	if got := said(); !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	w.step(28 * time.Hour) // the next look at a is due after 22 to 26 hours
	w.heard("w1", "west")
	if got := said(); !strings.HasPrefix(got[1], "Harbor: 2 devices, 0 scanned, 2 waiting, 0 underway, by [], own false [w1], silent for 28h3m0s") {
		t.Errorf("a day later: %s", got[1])
	}
}

// One worker, and nobody has chosen anything: it scans everything, wherever that is.
func TestIntegrationNothingChosen(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.exec(`DELETE FROM worker_sites`)
	w.exec(`UPDATE worker_keys SET revoked_at = now() WHERE worker_id <> 'w1'`)
	for id, ip := range map[string]string{"a": "192.0.2.10", "b": "198.51.100.10", "c": "203.0.113.10"} {
		w.comesTo(id, ip)
	}
	w.bind("a", "lan", "198.51.100.11")
	jobs := w.issue()
	if len(jobs) != 3 || len(jobs[0].GetTargets()) != 2 {
		t.Fatalf("it gets %v", jobs)
	}
	for _, j := range jobs {
		if j.GetForSiteId() != "" {
			t.Errorf("a job for one site: %v", j)
		}
	}
}

// Every worker is for a site, and one site has none. Its devices say so, and so does the list of sites. A worker with nothing chosen does them.
func TestIntegrationASiteThatNobodyScans(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.exec(`UPDATE worker_keys SET revoked_at = now() WHERE worker_id = 'w1'`)
	w.comesTo("a", "203.0.113.10")
	w.exec(`UPDATE devices SET site_id = 'depot'`)
	if got := w.goTo(); got != "" {
		t.Errorf("another site's worker gets %q", got)
	}
	scans, err := Scans(t.Context(), w.pool, "acme", "a", w.now)
	if err != nil || scans[0].State != NoWorkerAtSite || scans[0].NobodyAtName != "Depot" {
		t.Errorf("its page says %+v, %v", scans, err)
	}
	depot := func() SiteScans {
		t.Helper()
		list, err := ScansBySite(t.Context(), w.pool, "acme", w.now)
		if err != nil || len(list) != 3 || list[0].SiteID != "depot" {
			t.Fatal(list, err)
		}
		return list[0]
	}
	if s := depot(); s.Devices != 1 || s.Waiting != 1 || len(s.InCharge) != 0 {
		t.Errorf("the site: %+v", s)
	}
	w.exec(`UPDATE worker_keys SET revoked_at = NULL`)
	if s := depot(); !slices.Equal(s.InCharge, []string{"w1"}) {
		t.Errorf("with a worker that has chosen nothing: %+v", s)
	}
	if got := w.goTo(); got != "a=" {
		t.Errorf("then it goes to %q", got)
	}
}

// A device is in no range, and nobody knows at which site it is. Once every worker is for some site, it's still scanned: by one whose firewall guard opens
// its network.
func TestIntegrationNobodyKnowsTheSite(t *testing.T) {
	t.Parallel()
	const opens = `UPDATE workers SET guard_reach = '{"only": true, "open": [{"network": "203.0.113.0/24"}]}', guard_reach_at = $1::timestamptz - interval '1 hour' WHERE worker_id = 'west'`
	for _, tt := range []struct{ what, others, want string }{
		{"one without sites is there", `SELECT 1`, "a="},
		{"one without sites is there, and its guard keeps it out", `UPDATE workers SET guard_reach = '{"only": true, "open": []}', guard_reach_at = '2020-01-01' WHERE worker_id = 'w1'`, "a=mill"},
		{"every worker has a site", `DELETE FROM worker_address_spaces WHERE worker_id = 'w1'`, "a=mill"},
		{"and no guard says who gets in", `WITH none AS (UPDATE workers SET guard_reach = NULL) DELETE FROM worker_address_spaces WHERE worker_id = 'w1'`, ""},
		{"and one has a default route", `WITH everything AS (UPDATE workers SET guard_reach = '{"only": true, "open": [{"network": "0.0.0.0/0"}]}') DELETE FROM worker_address_spaces WHERE worker_id = 'w1'`, ""},
	} {
		w := twoSites(t)
		w.exec(opens, w.now)
		w.exec(tt.others)
		w.comesTo("a", "203.0.113.10")
		if got := w.goTo(); got != tt.want {
			scans, err := Scans(t.Context(), w.pool, "acme", "a", w.now)
			t.Errorf("%s: it goes to %q, want %q; its page says %+v, %v", tt.what, got, tt.want, scans, err)
		}
	}
}

// addresses issues the one job that's due, and returns which addresses it has.
func (w *world) addresses() (list []string) {
	w.t.Helper()
	jobs := w.issue()
	if len(jobs) != 1 {
		w.t.Fatalf("there are %d jobs", len(jobs))
	}
	for _, x := range jobs[0].GetTargets() {
		ip, _ := netip.AddrFromSlice(x.GetIp())
		list = append(list, ip.String())
	}
	slices.Sort(list)
	return list
}

func (w *world) again(id string) {
	w.t.Helper()
	w.exec(`UPDATE enrichment_jobs SET finished_at = $1, outcome = 'complete' WHERE finished_at IS NULL`, w.now)
	w.dueNow(id)
}

// A device has an address at each site. Each worker only connects to what's at its own, and to one in no range only if somebody at its site has seen it.
func TestIntegrationAnAddressAtTheOtherSite(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.comesTo("a", "192.0.2.10")
	w.bind("a", "lan", "198.51.100.10")
	w.bind("a", "lan", "203.0.113.10") // in no range
	w.exec(`UPDATE devices SET site_id = 'harbor'`)
	if got := w.addresses(); !slices.Equal(got, []string{"192.0.2.10"}) {
		t.Errorf("harbor's worker gets %v", got)
	}
	scans, err := Scans(t.Context(), w.pool, "acme", "a", w.now)
	if err != nil || len(scans[0].Elsewhere) != 2 || scans[0].Elsewhere[0].SiteName != "Mill" || scans[0].Elsewhere[1].SiteName != "" {
		t.Errorf("its page says %+v, %v", scans, err)
	}
	w.exec(`UPDATE bindings SET sources = '[{"reporter": "e1"}]' WHERE ip = '203.0.113.10'`) // harbor's eye
	w.again("a")
	if got := w.addresses(); !slices.Equal(got, []string{"192.0.2.10", "203.0.113.10"}) {
		t.Errorf("once harbor's eye has seen the third one, harbor's worker gets %v", got)
	}
}

// guard has a worker's host let it only into these networks, as it said that long ago.
func (w *world) guard(worker string, ago time.Duration, open ...string) {
	w.t.Helper()
	w.exec(`UPDATE workers SET guard_reach_at = $2, guard_reach = jsonb_build_object('only', true, 'open', (SELECT coalesce(jsonb_agg(jsonb_build_object('network', n)), '[]') FROM unnest($3::text[]) n)) WHERE worker_id = $1`,
		worker, w.now.Add(-ago), open)
}

// The site's own worker only gets into a part of it. What's in the rest goes to one without sites, if that one gets in, and otherwise it stays with the
// site's own, whose refusal says why.
func TestIntegrationWhoeverGetsIn(t *testing.T) {
	t.Parallel()
	const low, high = "192.0.2.0/26", "192.0.2.64/26"
	for _, tt := range []struct {
		what string
		do   func(w *world)
		want string
	}{
		{"nothing holds anybody back", func(*world) {}, "a=harbor b=harbor"},
		{"it gets into a part", func(w *world) { w.guard("east", time.Hour, low) }, "a=harbor b="},
		{"nobody else gets into the rest", func(w *world) { w.guard("east", time.Hour, low); w.guard("w1", time.Hour, low) }, "a=harbor b=harbor"},
		{"it gets into nothing", func(w *world) { w.guard("east", time.Hour) }, "a= b="},
		{"since four minutes ago", func(w *world) { w.guard("east", 4*time.Minute, low) }, "a=harbor b=harbor"},
		{"its guard keeps it out of one network", func(w *world) {
			w.exec(`UPDATE workers SET guard_reach = '{"only": false, "closed": [{"network": "192.0.2.64/26"}]}', guard_reach_at = $1::timestamptz - interval '1 hour' WHERE worker_id = 'east'`, w.now)
		}, "a=harbor b="},
		{"somebody has just opened something else for it", func(w *world) {
			w.guard("east", time.Hour, low)
			w.exec(`UPDATE workers SET guard_reach_before = guard_reach`)
			w.guard("east", time.Minute, low, "10.9.0.0/24")
		}, "a=harbor b="},
		{"another one of the site's own gets in there", func(w *world) {
			w.guard("east", time.Hour, low)
			w.worker("east2", "harbor")
		}, "a=harbor b=harbor"},
		{"that one is away for a moment", func(w *world) {
			w.guard("east", time.Hour, low)
			w.worker("east2", "harbor")
			w.exec(`UPDATE workers SET checked_at = $1 WHERE worker_id = 'east2'`, w.now.Add(-20*time.Minute))
		}, "a=harbor b=harbor"},
		{"that one is away for hours", func(w *world) {
			w.guard("east", time.Hour, low)
			w.worker("east2", "harbor")
			w.exec(`UPDATE workers SET checked_at = $1 WHERE worker_id = 'east2'`, w.now.Add(-3*time.Hour))
		}, "a=harbor b="},
		{"and so is the one without sites", func(w *world) {
			w.guard("east", time.Hour, low)
			w.worker("east2", "harbor")
			w.exec(`UPDATE workers SET checked_at = $1 WHERE worker_id IN ('east2', 'w1')`, w.now.Add(-3*time.Hour))
		}, "a=harbor b=harbor"},
		{"nobody knows, because the center was away as well", func(w *world) {
			w.guard("east", time.Hour, low)
			w.worker("east2", "harbor")
			w.exec(`UPDATE workers SET checked_at = $1 WHERE worker_id = 'east2'`, w.now.Add(-3*time.Hour))
			w.exec(`UPDATE workers SET joined_at = $1 WHERE worker_id = 'w1'`, w.now)
		}, "a=harbor b=harbor"},
		{"its own gets in everywhere, and has been away for hours", func(w *world) {
			w.guard("east", time.Hour, low, high)
			w.exec(`UPDATE workers SET checked_at = $1 WHERE worker_id = 'east'`, w.now.Add(-3*time.Hour))
		}, "a= b="},
		{"that one has been shut out", func(w *world) {
			w.guard("east", time.Hour, low)
			w.worker("east2", "harbor")
			w.exec(`UPDATE worker_keys SET revoked_at = $1 WHERE worker_id = 'east2'`, w.now)
		}, "a=harbor b="},
	} {
		w := twoSites(t)
		tt.do(w)
		w.comesTo("a", "192.0.2.10")
		w.comesTo("b", "192.0.2.70")
		if got := w.goTo(); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.what, got, tt.want)
		}
		w.clean()
		w.want(tt.what+", and that's how it stays", `SELECT count(*) FROM enrichment_jobs WHERE recalled`, "0")
	}

	// Whoever waits is only up to others because of a guard. If its site's own is away, it stays the site's, and goes there at once when that one is back.
	w := twoSites(t)
	w.guard("east", time.Hour, low, high)
	w.comesTo("a", "192.0.2.10")
	w.exec(`UPDATE workers SET checked_at = $1 WHERE worker_id = 'east'`, w.now.Add(-3*time.Hour))
	w.goTo()
	w.want("where it waits", `SELECT at_site FROM enrichment_schedule`, "harbor")

	// It changes while somebody waits, and while a job is out.
	w = twoSites(t)
	w.guard("east", time.Hour, low)
	w.comesTo("a", "192.0.2.10")
	w.comesTo("b", "192.0.2.70")
	if got := w.goTo(); got != "a=harbor b=" {
		t.Fatal(got)
	}
	w.guard("east", 5*time.Minute, high)
	w.clean()
	w.want("whose jobs are taken back", `SELECT device_id FROM enrichment_jobs WHERE recalled ORDER BY 1`, "a", "b")
	w.step(live + time.Second)
	w.heard("w1", "east", "west")
	w.clean()
	if got := w.goTo(); got != "a= b=harbor" {
		t.Errorf("its guard has other networks open now, and they go to %q", got)
	}

	// Who counts for blocks, and whose word about earlier scans still counts.
	w.exec(`UPDATE workers SET supports_blocks = worker_id = 'w1'`)
	for device, want := range map[string]bool{"a": true, "b": false} {
		if got, err := allWorkersSupportBlocks(t.Context(), w.pool, "acme", "lan", device, w.now); err != nil || got != want {
			t.Errorf("whether %s can have blocks: %v, want %v (%v)", device, got, want, err)
		}
		w.want("who scans "+device, `SELECT string_agg(worker_id, ' ') FROM `+scanners("'acme'", "'lan'", "'"+device+"'", "'"+w.now.Format(time.RFC3339Nano)+"'")+` x`, map[string]string{"a": "w1", "b": "east"}[device])
	}
}

// onlooker is a worker as the next test sees it, which works out by itself who scans where.
type onlooker struct {
	id                 string
	spaces, sites      []string
	heard, since       time.Duration // ago
	waits, itself, new bool
	now, before        said
}

// said is what a worker's guard lets it into.
type said struct {
	something, only bool
	nets            []netip.Prefix // open with only, and closed without
}

// counts is what the guard says, or what it said before, if it hasn't said so for long.
func (o onlooker) counts() said {
	if o.now.something && o.new {
		return o.before
	}
	return o.now
}

func (o onlooker) getsIn(ip netip.Addr) bool {
	guard := o.counts()
	listed := slices.ContainsFunc(guard.nets, func(n netip.Prefix) bool { return n.Contains(ip) })
	return (!o.waits || !o.itself || len(o.sites) == 0) && (!guard.something || listed == guard.only)
}

// opens is whether the guard names the address's network, which a default route doesn't.
func (o onlooker) opens(ip netip.Addr) bool {
	guard := o.counts()
	return guard.something && guard.only && slices.ContainsFunc(guard.nets, func(n netip.Prefix) bool { return n.Bits() > 0 && n.Contains(ip) })
}

// scansAt returns the site whose workers scan an address that's at this one, or "" if it's up to those without sites because of a guard. If nobody knows
// at which site it is, that's up to them as well, if one gets in. Otherwise it's for whoever's guard names its network.
func scansAt(workers []onlooker, space, site string, ip netip.Addr) string {
	own, in, others, named := 0, 0, false, ""
	last, stands := 1000*time.Hour, false // when the last of the site's own was heard that gets in, and whether somebody else could step in
	for _, o := range workers {
		if !slices.Contains(o.spaces, space) {
			continue
		}
		switch {
		case slices.Contains(o.sites, site):
			own++
			if o.getsIn(ip) {
				in++
				last = min(last, o.heard)
			}
		case len(o.sites) > 0 && o.getsIn(ip) && o.opens(ip):
			if first := slices.Min(o.sites); named == "" || first < named {
				named = first
			}
		case len(o.sites) == 0 && o.getsIn(ip):
			others = true
			stands = stands || o.heard < 2*time.Minute && !o.waits && o.since >= time.Hour
		}
	}
	switch {
	case site == "" && !others:
		return named
	case site == "" || own == in:
		return site
	case in == 0 && others, in > 0 && last >= time.Hour && stands:
		return ""
	}
	return site
}

// Looking again at all who wait asks once for a whole network. What it says is compared with what the test works out itself, for random workers that
// have guards which cut through networks, are away, or wait. The same networks are at other sites in the other address space.
func TestIntegrationLookingAgainSaysWhoScans(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'dmz', 'DMZ') ON CONFLICT DO NOTHING`)
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'pier', 'Pier', 'dmz'), ('acme', 'quay', 'Quay', 'dmz')`)
	w.exec(`DELETE FROM ranges`)
	ranges := map[string]map[string]string{
		"lan": {"192.0.2.0/24": "harbor", "192.0.2.128/28": "mill", "198.51.100.0/24": "mill", "10.7.0.0/22": "harbor", "2001:db8:1::/64": "mill"},
		"dmz": {"192.0.2.0/24": "pier", "10.7.0.0/22": "quay", "10.7.2.0/24": "pier", "2001:db8:1::/64": "quay"},
	}
	siteOf := map[string]string{} // of each device, by its smallest range
	at := map[string]netip.Addr{}
	n := 0
	for space, list := range ranges {
		for cidr, site := range list {
			n++
			w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', $1, $2, $3, 'e1', 'attached', $4, 'eth0')`, fmt.Sprintf("n%d", n), site, space, cidr)
		}
		for i, from := range []string{"192.0.2.%d", "198.51.100.%d", "203.0.113.%d", "10.7.1.%d", "10.7.2.%d", "2001:db8:1::%d"} {
			for j := range 9 {
				id := fmt.Sprintf("%s-%d-%d", space, i, j)
				at[id] = netip.MustParseAddr(fmt.Sprintf(from, 101+j*8))
				w.device(id)
				w.bind(id, space, at[id].String())
				w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason, at_site) VALUES ('acme', $1, $2, $3, 'scheduled', 'x')`, id, space, w.now)
				bits := -1
				for cidr, site := range list {
					if p := netip.MustParsePrefix(cidr); p.Contains(at[id]) && p.Bits() > bits {
						siteOf[id], bits = site, p.Bits()
					}
				}
			}
		}
	}
	cuts := []string{"192.0.2.0/24", "192.0.2.0/25", "192.0.2.104/29", "192.0.2.128/28", "198.51.100.0/24", "198.51.100.112/28", "10.7.0.0/22", "10.7.1.0/24", "10.7.2.144/28", "10.0.0.0/8", "2001:db8:1::/64", "2001:db8:1::/121", "2001:db8:1::160/124",
		"203.0.113.0/24", "203.0.113.112/28", "0.0.0.0/0", "::/0"}
	rnd := rand.New(rand.NewPCG(3, 3)) //nolint:gosec // a test
	seen := map[string]int{}
	for round := range 60 {
		for _, table := range []string{"worker_sites", "worker_address_spaces", "worker_keys", "workers"} {
			w.exec(`DELETE FROM ` + table)
		}
		var workers []onlooker
		for i := range 2 + rnd.IntN(5) {
			o := onlooker{id: fmt.Sprintf("n%d", i), spaces: [][]string{{"lan"}, {"dmz"}, {"lan", "dmz"}}[rnd.IntN(3)], heard: []time.Duration{0, 0, 20 * time.Minute, 3 * time.Hour}[rnd.IntN(4)], since: []time.Duration{10 * time.Minute, 5 * time.Hour}[rnd.IntN(2)],
				waits: rnd.IntN(6) == 0, itself: rnd.IntN(2) == 0, new: rnd.IntN(3) == 0}
			for _, site := range []string{"harbor", "mill", "pier", "quay"} {
				if rnd.IntN(4) == 0 {
					o.sites = append(o.sites, site)
				}
			}
			for _, g := range []*said{&o.now, &o.before} {
				g.something, g.only = rnd.IntN(4) > 0, rnd.IntN(3) > 0
				for _, c := range cuts {
					if g.something && rnd.IntN(4) == 0 {
						g.nets = append(g.nets, netip.MustParsePrefix(c))
					}
				}
			}
			workers = append(workers, o)
			w.worker(o.id, o.sites...)
			w.exec(`DELETE FROM worker_address_spaces WHERE worker_id = $1`, o.id)
			w.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) SELECT 'acme', $1, unnest($2::text[])`, o.id, o.spaces)
			w.exec(`UPDATE workers SET checked_at = $2, joined_at = $3, waits_for_guard = CASE WHEN $4 THEN 'not yet' ELSE '' END, site_choice = CASE WHEN $5 THEN 'itself' ELSE 'people' END, guard_reach_at = $6 WHERE worker_id = $1`,
				o.id, w.now.Add(-o.heard), w.now.Add(-o.since), o.waits, o.itself, w.now.Add(-map[bool]time.Duration{true: time.Minute, false: time.Hour}[o.new]))
			for column, g := range map[string]said{"guard_reach": o.now, "guard_reach_before": o.before} {
				if g.something {
					w.exec(`UPDATE workers SET `+column+` = jsonb_build_object('only', $2::boolean, CASE WHEN $2 THEN 'open' ELSE 'closed' END, (SELECT coalesce(jsonb_agg(jsonb_build_object('network', n)), '[]') FROM unnest($3::cidr[]) n)) WHERE worker_id = $1`, o.id, g.only, append([]netip.Prefix{}, g.nets...))
				}
			}
		}
		if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error { return w.r.lookAgain(t.Context(), tx, "acme") }); err != nil {
			t.Fatal(err)
		}
		rows, _ := w.pool.Query(t.Context(), `SELECT s.device_id, s.address_space_id, s.at_site, coalesce(`+atSite("$1", "s.device_id", "s.address_space_id", "$2")+`, '') FROM enrichment_schedule s`, "acme", w.now)
		var id, space, got, alone string
		if _, err := pgx.ForEachRow(rows, []any{&id, &space, &got, &alone}, func() error {
			want := scansAt(workers, space, siteOf[id], at[id])
			if got != want || alone != want {
				t.Errorf("round %d: %s at %s in %s is up to %q, and %q if it's asked about alone, want %q\n%+v", round, at[id], siteOf[id], space, got, alone, want, workers)
			}
			switch {
			case siteOf[id] == "" && want != "":
				seen["whoever is named"]++
			case siteOf[id] != "" && want == "":
				seen["others"]++
			case want != "":
				seen["its site"]++
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if t.Failed() {
			return // one round says enough
		}
	}
	if seen["others"] < 200 || seen["its site"] < 200 || seen["whoever is named"] < 40 {
		t.Errorf("that shows little: %v", seen)
	}
}

// A site's own worker was kept out, and it isn't the device's turn again until tomorrow. It is at once if others are to scan it from now on.
func TestIntegrationRefusedAndThenUpToOthers(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ what, sql, want string }{
		{"nothing changes", `SELECT 1`, ""},
		{"its range moves to another site", `UPDATE ranges SET site_id = 'mill' WHERE range_id = 'r1'`, "a=mill"},
		{"its range moves to a site that nobody is for", `UPDATE ranges SET site_id = 'depot' WHERE range_id = 'r1'`, "a="},
		{"its site's worker is for everything now", `DELETE FROM worker_sites WHERE worker_id = 'east'`, "a="},
		{"no worker is for any site now", `DELETE FROM worker_sites`, "a="},
		{"another site's worker is for everything now", `DELETE FROM worker_sites WHERE worker_id = 'west'`, ""},
	} {
		w := twoSites(t)
		w.refused("a", "192.0.2.10")
		w.exec(`UPDATE worker_sites SET added_at = $1`, w.now.Add(-24*time.Hour))
		w.exec(tt.sql)
		w.clean()
		if got := w.goTo(); got != tt.want {
			t.Errorf("%s: it goes to %q, want %q", tt.what, got, tt.want)
		}
		w.want(tt.what+", and how often it was refused", `SELECT refused_looks FROM enrichment_schedule`, map[bool]string{true: "7", false: "0"}[tt.want == ""])
	}
}

// A device has two addresses at a site, and its own worker only gets to one of them. Nobody is sent to the other one with that job.
func TestIntegrationWhoeverGetsInToOneOfTwo(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.guard("east", time.Hour, "192.0.2.0/26")
	w.comesTo("a", "192.0.2.10")
	w.bind("a", "lan", "192.0.2.70")
	if got := w.addresses(); !slices.Equal(got, []string{"192.0.2.10"}) {
		t.Errorf("it's sent to %v", got)
	}
}

// Only a worker that's away gets in, and others have refused the device until it's their turn again in hours. It's looked at as soon as that one is back.
func TestIntegrationRefusedUntilSomebodyIsBack(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.refused("a", "192.0.2.10")
	w.exec(`UPDATE worker_sites SET added_at = $1`, w.now.Add(-24*time.Hour))
	w.exec(`UPDATE workers SET joined_at = $1`, w.now.Add(-24*time.Hour))
	w.step(10 * time.Minute)
	w.heard("w1", "east", "west")
	w.clean()
	if got := w.goTo(); got != "" {
		t.Errorf("nobody has come back, and it goes to %q", got)
	}
	w.exec(`UPDATE workers SET joined_at = $1 WHERE worker_id = 'w1'`, w.now)
	w.clean()
	if got := w.goTo(); got != "a=harbor" {
		t.Errorf("one is back, and it goes to %q", got)
	}
}

// The address at the site that its page names can't be scanned. Then it's scanned at the other one, and it doesn't come back every minute with nothing to do.
func TestIntegrationOnlyTheOtherAddressCanBeScanned(t *testing.T) {
	t.Parallel()
	for what, sql := range map[string]string{
		"its range is switched off":       `UPDATE ranges SET port_scan = false WHERE range_id = 'r1'`,
		"it's excluded":                   `INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', 'x', 'lan', '192.0.2.0/28')`,
		"it's contested":                  `UPDATE bindings SET contested = true WHERE ip = '192.0.2.10'`,
		"this installation never does it": `SELECT 1`,
	} {
		w := twoSites(t)
		if sql == `SELECT 1` {
			w.r.cfg.Never = []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32")}
		}
		w.comesTo("a", "192.0.2.10")
		w.bind("a", "lan", "198.51.100.10")
		w.exec(`UPDATE devices SET site_id = 'harbor'`)
		w.exec(sql)
		if got := w.goTo(); got != "a=mill" {
			t.Errorf("%s: it goes to %q", what, got)
		}
		w.clean()
		w.want(what, `SELECT due_at = 'infinity' FROM enrichment_schedule`, "false")
	}
}

// A device's page says Harbor, but this installation never scans its address there. So its jobs go to the other one's site, and what matters for blocks,
// and for what somebody saw earlier, are the workers there.
func TestIntegrationBlocksWhereTheOtherAddressIs(t *testing.T) {
	t.Parallel()
	both := func(t *testing.T) *world {
		w := twoSites(t)
		w.r.cfg.Never = []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32")}
		w.enableWholeBlocks()
		w.exec(`UPDATE workers SET supports_blocks = true`)
		w.newcomer("d1", "192.0.2.10", "198.51.100.10")
		w.exec(`UPDATE devices SET site_id = 'harbor'`)
		w.heard("w1", "east", "west")
		j := w.askAlone("d1", "lan")
		if j.GetForSiteId() != "mill" || len(j.GetTargets()) != 1 {
			t.Fatalf("it goes to %q, for %d addresses", j.GetForSiteId(), len(j.GetTargets()))
		}
		res := w.found(j, 0, complete, ports{22: ssh("9.6")}, nil, nil)
		res.WorkerID = "west"
		w.apply(res)
		return w
	}
	for _, tt := range []struct {
		what, sql string
		block     bool
	}{
		{"both are new", `SELECT 1`, true},
		{"the one at Harbor is old", `UPDATE workers SET supports_blocks = false WHERE worker_id = 'east'`, true},
		{"the one at Mill is old", `UPDATE workers SET supports_blocks = false WHERE worker_id = 'west'`, false},
		{"everybody shuts out the one at Harbor", `UPDATE workers SET shut_out_told = true WHERE worker_id = 'east'`, true},
		{"everybody shuts out the one at Mill", `UPDATE workers SET shut_out_told = true WHERE worker_id = 'west'`, false},
	} {
		t.Run(tt.what, func(t *testing.T) {
			t.Parallel()
			w := both(t)
			w.step(day)
			w.heard("w1", "east", "west")
			w.exec(tt.sql)
			if j := w.askAlone("d1", "lan"); j.GetForSiteId() != "mill" || (j.GetBlock() != nil) != tt.block {
				t.Errorf("its daily scan at %q has the block %v", j.GetForSiteId(), j.GetBlock())
			}

			// Somebody asks for every port, while nothing is in the way yet.
			w = both(t)
			if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error { return RequestAllPorts(t.Context(), tx, "acme", "d1", w.now) }); err != nil {
				t.Fatal(err)
			}
			w.exec(tt.sql)
			jobs := w.issue()
			if tt.block != (len(jobs) == 1 && jobs[0].GetBlock() != nil && jobs[0].GetForSiteId() == "mill") {
				t.Errorf("the round goes on with %v", jobs)
			}
			w.want("whether the round goes on", `SELECT manual_next_block IS NOT NULL FROM device_block_state`, strconv.FormatBool(tt.block))
		})
	}
	w := both(t)
	if err := w.r.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		a := applier{Tx: tx, org: "acme", space: "lan", received: w.now, job: &enrichv1.Job{DeviceId: "d1"}, never: w.r.cfg.Never}
		for worker, want := range map[string]bool{"west": false, "east": true, "w1": true} {
			if gone, err := a.gone(ctx, worker); err != nil || gone != want {
				t.Errorf("%s isn't one of its workers any more: %v, want %v (%v)", worker, gone, want, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Two eyes at two sites have the same range. Which of them counts for a device is the same for its site and for its addresses.
func TestIntegrationOneRangeAtTwoSites(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'e2', 'mill', 'Other eye', 'lan')`)
	w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'a0', 'mill', 'lan', 'e2', 'attached', '192.0.2.0/24', 'eth0')`)
	w.exec(`DELETE FROM worker_sites WHERE worker_id = 'east'`) // harbor has no worker of its own
	w.exec(`INSERT INTO worker_sites VALUES ('acme', 'east', 'depot')`)
	w.comesTo("a", "192.0.2.10")
	w.comesTo("b", "192.0.2.11")
	w.exec(`UPDATE devices SET site_id = CASE device_id WHEN 'a' THEN 'harbor' ELSE 'mill' END`)
	jobs := w.issue()
	if len(jobs) != 2 || jobs[0].GetForSiteId() != "" || jobs[1].GetForSiteId() != "mill" || len(jobs[0].GetTargets()) != 1 {
		t.Errorf("the jobs are %v", jobs)
	}

	// The other eye has seen it last. It could be at either, so it stays where its job is.
	w.exec(`UPDATE devices SET site_id = CASE device_id WHEN 'a' THEN 'mill' ELSE 'harbor' END`)
	w.clean()
	w.want("taken back", `SELECT count(*) FROM enrichment_jobs WHERE recalled`, "0")
	w.exec(`UPDATE ranges SET site_id = 'mill' WHERE range_id = 'r1'`) // now it's only at the mill, which has its own worker
	w.clean()
	w.want("taken back once there's no doubt", `SELECT device_id FROM enrichment_jobs WHERE recalled`, "a")
}

// The job is at one without sites, since the device's site has no worker of its own. Then somebody enters a smaller network at a site that has one.
// The larger one still has the address, but it doesn't count any more.
func TestIntegrationASmallerRangeComesLater(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.exec(`DELETE FROM ranges WHERE range_id = 'r2'`)
	w.exec(`DELETE FROM worker_sites WHERE worker_id = 'east'`)
	w.exec(`INSERT INTO worker_sites VALUES ('acme', 'east', 'depot')`)
	w.comesTo("a", "192.0.2.130")
	if got := w.goTo(); got != "a=" {
		t.Fatal(got)
	}
	w.clean()
	w.want("before", `SELECT recalled FROM enrichment_jobs`, "false")
	w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'r2', 'mill', 'lan', 'e1', 'attached', '192.0.2.128/28', 'eth1')`)
	w.clean()
	w.want("after", `SELECT recalled FROM enrichment_jobs`, "true")
}

// A job has 256 addresses at most. A device can have more at another site, with newer ones first, and they don't push out the one that's here.
func TestIntegrationHundredsOfAddressesElsewhere(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'big', 'mill', 'lan', 'e1', 'attached', '10.9.0.0/16', 'eth9')`)
	w.comesTo("a", "192.0.2.10")
	for i := range 300 {
		w.bind("a", "lan", fmt.Sprintf("10.9.%d.%d", i/200, i%200+1))
	}
	w.exec(`UPDATE bindings SET last_observed = last_observed + interval '1 hour' WHERE ip <<= '10.9.0.0/16'`)
	w.exec(`UPDATE devices SET site_id = 'harbor'`)
	if got := w.addresses(); !slices.Equal(got, []string{"192.0.2.10"}) {
		t.Errorf("harbor's worker gets %d addresses, the first is %v", len(got), got[:min(1, len(got))])
	}
}

// Whatever addresses a device has, wherever its page says that it is and whoever the workers are: if any address can be scanned, it is.
func TestIntegrationNobodyDropsOut(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	rnd := rand.New(rand.NewPCG(3, 9)) //nolint:gosec // a test
	w.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'e2', 'mill', 'Other eye', 'lan')`)
	w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'a0', 'mill', 'lan', 'e2', 'attached', '192.0.2.64/26', 'eth0'),
		('acme', 'b0', 'harbor', 'lan', 'e1', 'attached', '192.0.2.64/26', 'eth3'), ('acme', 'c0', 'depot', 'lan', 'e2', 'attached', '198.51.100.64/26', 'eth4')`)
	w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface, port_scan) VALUES ('acme', 'off', 'harbor', 'lan', 'e1', 'attached', '192.0.2.32/27', 'eth5', false)`)
	w.exec(`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', 'x', 'lan', '198.51.100.32/27')`)
	w.r.cfg.Never = []netip.Prefix{netip.MustParsePrefix("192.0.2.96/27"), netip.MustParsePrefix("203.0.113.16/28")}
	next := map[string]int{}
	for i := range 60 {
		id := fmt.Sprintf("d%02d", i)
		w.device(id)
		for range 1 + rnd.IntN(3) {
			net := []string{"192.0.2.", "198.51.100.", "203.0.113."}[rnd.IntN(3)]
			next[net]++
			w.bind(id, "lan", fmt.Sprintf("%s%d", net, next[net]*2))
		}
		w.exec(`UPDATE devices SET site_id = nullif($2, '') WHERE device_id = $1`, id, []string{"harbor", "mill", "depot", ""}[rnd.IntN(4)])
		w.dueNow(id)
	}
	w.exec(`UPDATE bindings SET sources = '[{"reporter": "e2"}]' WHERE get_byte(int8send(hashtext(ip::text)::bigint), 7) % 3 = 0`)
	w.exec(`UPDATE workers SET places = 1000`)
	got := map[string]bool{}
	for _, j := range w.issue() {
		got[j.GetDeviceId()] = len(j.GetTargets()) > 0
	}
	// What can be scanned is what a job would be about if there were no sites.
	var can []string
	if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
		not, err := w.r.exclusions(t.Context(), tx, "acme", "lan")
		if err != nil {
			return err
		}
		for i := range 60 {
			id := fmt.Sprintf("d%02d", i)
			all, near, err := targets(t.Context(), tx, "acme", "lan", id, not, nil)
			if err != nil {
				return err
			}
			if len(all)+len(near) > 0 {
				can = append(can, id)
			}
		}
		return nil
	}); err != nil || len(can) < 30 {
		t.Fatal(len(can), err)
	}
	for _, id := range can {
		if !got[id] {
			t.Errorf("%s can be scanned, and isn't", id)
		}
	}
	if len(got) != len(can) {
		t.Errorf("%d devices have a job, and %d can be scanned", len(got), len(can))
	}
	// And nobody's job is taken back again, or given out for nothing.
	w.clean()
	w.want("taken back", `SELECT count(*) FROM enrichment_jobs WHERE recalled`, "0")
	if again := w.goTo(); again != "" {
		t.Errorf("a minute later, there are jobs again: %s", again)
	}
}

// A worker that waits for its host's firewall guard gets nothing, and nobody of another site does its work.
func TestIntegrationAWorkerThatWaitsForItsGuard(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.exec(`UPDATE workers SET waits_for_guard = 'gone' WHERE worker_id = 'east'`)
	w.comesTo("a", "192.0.2.10")
	w.comesTo("b", "198.51.100.10")
	if got := w.goTo(); got != "b=mill" {
		t.Errorf("the jobs go to %q", got)
	}
	w.exec(`UPDATE workers SET waits_for_guard = ''`)
	if got := w.goTo(); got != "a=harbor" {
		t.Errorf("once it's in place, they go to %q", got)
	}
}

// Nobody gets a part of all ports while a usual scan is late. But one that waits at another site is none of these workers' business.
func TestIntegrationWhoseScansAreLate(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.comesTo("a", "192.0.2.10")
	w.step(2 * time.Hour)
	w.heard("w1", "east", "west")
	list, err := loadCrew(t.Context(), w.pool, "acme", w.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
		d, _, err := list.desk(t.Context(), tx, "acme", w.now, nil)
		if err != nil {
			return err
		}
		for _, c := range list.circles() {
			late, err := c.late(t.Context(), tx, "acme", d, w.now)
			if err != nil {
				return err
			}
			if harbor := c.lanes[0].site == "harbor"; late != harbor {
				t.Errorf("for %v, it's late: %v", c.lanes, late)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Where a device is, is only worked out once while it waits. If that changes, it's noticed before it gets a job, or else within a minute.
func TestIntegrationADeviceThatWaitsMoves(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.exec(`UPDATE workers SET places = 0, waits_for_guard = 'gone' WHERE worker_id = 'east'`)
	w.comesTo("a", "192.0.2.10")
	w.comesTo("b", "192.0.2.11")
	if got := w.goTo(); got != "" {
		t.Fatalf("the jobs go to %q", got)
	}
	w.want("where they wait", `SELECT device_id, at_site FROM enrichment_schedule ORDER BY 1`, "a harbor", "b harbor")
	w.exec(`UPDATE ranges SET site_id = 'mill' WHERE range_id = 'r1'`)
	w.clean()
	if got := w.goTo(); got != "a=mill b=mill" {
		t.Errorf("the range has another site, and they go to %q", got)
	}

	// Nobody has looked again since, and its row still has the old site.
	w.comesTo("c", "198.51.100.30")
	w.exec(`UPDATE enrichment_schedule SET at_site = 'mill' WHERE device_id = 'c'`)
	w.exec(`UPDATE ranges SET site_id = 'depot' WHERE range_id = 'r3'`)
	if got := w.goTo(); got != "c=" {
		t.Errorf("it has moved since, and goes to %q", got)
	}
}

// Somebody has asked for every port of a device, and its next look is far off. The round has to move along with the device's range, too.
func TestIntegrationARoundThatWaitsMoves(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.comesTo("a", "192.0.2.10")
	w.exec(`UPDATE enrichment_schedule SET due_at = $1, at_site = 'harbor'`, w.now.Add(20*24*time.Hour))
	w.exec(`INSERT INTO device_block_state (org_id, device_id, address_space_id, manual_next_block, round_at) VALUES ('acme', 'a', 'lan', 0, $1)
		ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE SET manual_next_block = 0, round_at = $1`, w.now.Add(-time.Minute))
	w.exec(`UPDATE ranges SET site_id = 'mill' WHERE range_id = 'r1'`)
	w.clean()
	w.want("where it waits", `SELECT at_site FROM enrichment_schedule`, "mill")
}

// A job that was taken back is given up on after two minutes. But it's on the bus for as long as it may begin, and whoever gets it by then has to
// know that it isn't wanted.
func TestIntegrationWorkersHearOfAJobThatWasTakenBack(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.comesTo("a", "192.0.2.10")
	if got := w.goTo(); got != "a=harbor" {
		t.Fatal(got)
	}
	w.exec(`DELETE FROM worker_sites WHERE worker_id = 'east'`)
	w.exec(`INSERT INTO worker_sites VALUES ('acme', 'east', 'depot')`)
	w.clean()
	heard := func(what string, lost, issued time.Duration, want string) {
		t.Helper()
		w.exec(`UPDATE enrichment_jobs SET lost_at = now() + $1::interval, issued_at = now() + $2::interval, start_before = now() + $2::interval + interval '1 hour'`, lost.String(), issued.String())
		w.want(what, `SELECT count(*) FROM worker_keys k, cancelled_jobs(k.nkey) WHERE k.worker_id = 'east' AND (SELECT recalled FROM enrichment_jobs)`, want)
	}
	heard("right away", 2*time.Minute, 0, "1")
	heard("after it was given up on", -time.Minute, -3*time.Minute, "1")
	heard("when only a worker whose clock is wrong would begin it", -20*time.Hour, -23*time.Hour, "1")
	heard("once it's gone from the bus", -20*time.Hour, -25*time.Hour, "0")
}

// One that's just been let in, and hasn't said a word yet, isn't somebody without sites.
func TestIntegrationAWorkerThatHasNeverSaidAnything(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.exec(`DELETE FROM worker_address_spaces WHERE worker_id = 'w1'`)
	w.exec(`UPDATE workers SET checked_at = NULL, knows_sites = false WHERE worker_id = 'east'`)
	now := w.now.Format(time.RFC3339)
	w.want("at the depot", `SELECT count(*) FROM scan_workers('acme', 'lan', 'depot', '`+now+`')`, "0")
	w.want("at its own site", `SELECT worker_id FROM scan_workers('acme', 'lan', 'harbor', '`+now+`')`, "east")
}

// The site has devices in two address spaces, and its worker is only for one of them.
func TestIntegrationNobodyInOneOfTwoAddressSpaces(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'dmz', 'DMZ') ON CONFLICT DO NOTHING`)
	w.exec(`UPDATE worker_address_spaces SET address_space_id = 'dmz' WHERE worker_id = 'west'`)
	w.comesTo("a", "192.0.2.10")
	w.device("b")
	w.bind("b", "dmz", "192.0.2.11")
	w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) VALUES ('acme', 'b', 'dmz', $1, 'scheduled')`, w.now)
	w.exec(`UPDATE devices SET site_id = 'harbor'`)
	of := func(site string) SiteScans {
		t.Helper()
		list, err := ScansBySite(t.Context(), w.pool, "acme", w.now)
		if err != nil {
			t.Fatal(err)
		}
		return list[slices.IndexFunc(list, func(s SiteScans) bool { return s.SiteID == site })]
	}
	if s := of("harbor"); !slices.Equal(s.NobodyIn, []string{"dmz"}) || !slices.Equal(s.InCharge, []string{"east"}) || !s.Own || s.StandIn {
		t.Errorf("harbor: %+v", s)
	}
	// Its own is away, and the only one without sites can't get there.
	w.exec(`UPDATE worker_address_spaces SET address_space_id = 'dmz' WHERE worker_id = 'w1'`)
	w.step(2 * time.Hour)
	w.heard("w1", "west")
	w.exec(`DELETE FROM enrichment_schedule WHERE device_id = 'b'`)
	if s := of("harbor"); !slices.Equal(s.InCharge, []string{"east"}) || !s.Own || s.StandIn || s.OwnSilentSince.IsZero() {
		t.Errorf("harbor, whose worker is away: %+v", s)
	}
}

// Somebody corrects the site of a range while its devices are being scanned. The jobs come back, and go to the right one.
func TestIntegrationARangeMovesWhileAJobIsOut(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.comesTo("a", "192.0.2.10")
	w.comesTo("both", "192.0.2.11")
	w.bind("both", "lan", "198.51.100.11")
	// Harbor's eye has seen these, too. Nobody scans them, so they don't keep the job there.
	for _, ip := range []string{"fe80::10", "203.0.113.10", "203.0.113.20"} {
		w.bind("a", "lan", ip)
	}
	w.exec(`UPDATE bindings SET sources = '[{"reporter": "e1"}]' WHERE device_id = 'a'`)
	w.exec(`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', 'x', 'lan', '203.0.113.10/32')`)
	w.r.cfg.Never = []netip.Prefix{netip.MustParsePrefix("203.0.113.20/32")}
	w.exec(`UPDATE devices SET site_id = 'harbor'`)
	if got := w.goTo(); got != "a=harbor both=harbor" {
		t.Fatal(got)
	}
	// The other site's eye has seen it last. That's no reason to begin again: its address here is still here.
	w.exec(`UPDATE devices SET site_id = 'mill' WHERE device_id = 'both'`)
	w.clean()
	w.want("before", `SELECT device_id, recalled FROM enrichment_jobs ORDER BY 1`, "a false", "both false")

	w.exec(`UPDATE ranges SET site_id = 'mill' WHERE range_id = 'r1'`)
	w.clean()
	w.want("after", `SELECT device_id, recalled FROM enrichment_jobs ORDER BY 1`, "a true", "both true")
	w.step(live + time.Second)
	w.heard("w1", "east", "west")
	if got := w.goTo(); got != "a=mill both=mill" {
		t.Errorf("then they go to %q", got)
	}
}

// At a site are the worker that does everything there, one that has just been let in, and one that waits for its guard. The page of a device
// speaks of the one that matters.
func TestIntegrationWhomADeviceWaitsFor(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.worker("new", "harbor")
	w.exec(`UPDATE workers SET checked_at = NULL, knows_sites = false WHERE worker_id = 'new'`)
	w.exec(`UPDATE worker_keys SET enrolled_at = $1 WHERE worker_id = 'new'`, w.now.Add(-5*time.Minute))
	w.comesTo("a", "192.0.2.10")
	waits := func(what, id string, guard bool) {
		t.Helper()
		list, err := Scans(t.Context(), w.pool, "acme", "a", w.now)
		if err != nil || len(list) != 1 {
			t.Fatal(list, err)
		}
		if s := list[0]; s.State != Planned || s.AwayID != id || s.WaitsForGuard != guard {
			t.Errorf("%s: state %v, it waits for %q, and for the guard: %v", what, s.State, s.AwayID, s.WaitsForGuard)
		}
	}
	waits("its worker is there", "", false)
	w.exec(`UPDATE workers SET waits_for_guard = 'gone' WHERE worker_id = 'east'`)
	waits("its worker waits for the guard", "east", true)
	w.exec(`UPDATE workers SET waits_for_guard = '' WHERE worker_id = 'east'`)
	w.step(3 * time.Minute)
	waits("nobody is there", "east", false)
}

// The site's own worker is missing in one address space, and in the other one, somebody without sites does it all the time.
func TestIntegrationAwayInOneOfTwoAddressSpaces(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'dmz', 'DMZ') ON CONFLICT DO NOTHING`)
	w.exec(`UPDATE worker_address_spaces SET address_space_id = 'dmz' WHERE worker_id = 'w1'`)
	w.comesTo("a", "192.0.2.10")
	w.device("b")
	w.bind("b", "dmz", "192.0.2.11")
	w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) VALUES ('acme', 'b', 'dmz', $1, 'scheduled')`, w.now)
	w.exec(`UPDATE devices SET site_id = 'harbor'`)
	of := func() SiteScans {
		t.Helper()
		list, err := ScansBySite(t.Context(), w.pool, "acme", w.now)
		if err != nil {
			t.Fatal(err)
		}
		return list[slices.IndexFunc(list, func(s SiteScans) bool { return s.SiteID == "harbor" })]
	}
	w.step(20 * time.Minute)
	w.heard("w1", "west")
	if s := of(); !s.Own || s.StandIn || s.OwnSilentSince.IsZero() {
		t.Errorf("w1 can't get to where east is missing: %+v", s)
	}
	// One that has been let in and has never said anything wasn't last heard at any time.
	w.exec(`UPDATE workers SET checked_at = NULL WHERE worker_id = 'east'`)
	if s := of(); !s.OwnSilentSince.IsZero() {
		t.Errorf("east has never said anything: %+v", s)
	}
}

// Thousands wait for a worker that's away. A round for the others doesn't even look at them.
func TestIntegrationWhoWaitsIsntLookedAt(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.exec(`DELETE FROM worker_address_spaces WHERE worker_id = 'w1'`)
	w.exec(`UPDATE workers SET checked_at = $1 WHERE worker_id = 'east'`, w.now.Add(-10*time.Minute))
	w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) SELECT 'acme', 'far' || n, 1, 'mac', 'active', now(), false, now(), now(), now() FROM generate_series(1, 6000) n`)
	w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason, goes_first, at_site) SELECT 'acme', 'far' || n, 'lan', CASE WHEN n > 3000 THEN $1::timestamptz + interval '1 day' ELSE $1 END, 'scheduled', false, CASE WHEN n > 3000 THEN NULL ELSE 'harbor' END FROM generate_series(1, 6000) n`, w.now.Add(-time.Minute))
	w.comesTo("a", "198.51.100.10")
	w.analyze()
	var wait []string
	var read int
	if err := pgx.BeginFunc(t.Context(), dbtest.AppOf(w.pool), func(tx pgx.Tx) error { // the pool of the tests hides a neighbor, and that hides the indexes, too
		if _, err := w.r.issueFor(t.Context(), tx, "acme", &wait); err != nil {
			return err
		}
		return tx.QueryRow(t.Context(), `SELECT seq_tup_read + coalesce(idx_tup_fetch, 0) FROM pg_stat_xact_user_tables WHERE relname = 'enrichment_schedule'`).Scan(&read)
	}); err != nil {
		t.Fatal(err)
	}
	w.want("the job", `SELECT device_id || '=' || for_site_id FROM enrichment_jobs`, "a=mill")
	if read > 100 {
		t.Errorf("the round has read %d lines of the schedule, for one device", read)
	}
}

// Before there were sites, a device was refused again and again by the worker of the other site, and each time it waits twice as long. It has its
// turn as soon as its own worker is for its site.
func TestIntegrationRefusedByTheWrongSite(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.exec(`DELETE FROM worker_sites`)
	w.comesTo("a", "192.0.2.10")
	if got := w.goTo(); got != "a=" {
		t.Fatal(got)
	}
	w.exec(`UPDATE enrichment_jobs SET finished_at = $1, outcome = 'refused', worker_id = 'west'`, w.now)
	w.exec(`UPDATE enrichment_schedule SET finished_at = greatest(issued_at, $1), outcome = 'refused', refused_looks = 7, refusals = '[{"ip": "192.0.2.10", "why": "guarded"}]', due_at = $1::timestamptz + interval '10 hours'`, w.now)
	w.step(time.Minute)
	w.heard("w1", "east", "west")
	w.clean()
	if got := w.goTo(); got != "" {
		t.Errorf("nothing has changed, and it goes to %q", got)
	}
	w.exec(`INSERT INTO worker_sites (org_id, worker_id, site_id, added_at) VALUES ('acme', 'east', 'harbor', $1), ('acme', 'west', 'mill', $1)`, w.now)
	w.clean()
	if got := w.goTo(); got != "a=harbor" {
		t.Errorf("its site has got a worker, and it goes to %q", got)
	}
	w.want("how often it was refused", `SELECT refused_looks FROM enrichment_schedule`, "0") // or one more would mean a long wait again

	// Its own worker's guard doesn't let it there either. Then that's how it is, and it waits like any other.
	w.step(5 * time.Minute)
	w.heard("w1", "east", "west")
	w.exec(`UPDATE enrichment_jobs SET finished_at = $1, outcome = 'refused', worker_id = 'east' WHERE finished_at IS NULL`, w.now)
	w.exec(`UPDATE enrichment_schedule SET finished_at = greatest(issued_at, $1), outcome = 'refused', refused_looks = 1, refusals = '[{"ip": "192.0.2.10", "why": "guarded"}]', due_at = $1::timestamptz + interval '10 minutes'`, w.now)
	w.step(time.Minute)
	w.heard("w1", "east", "west")
	w.clean()
	if got := w.goTo(); got != "" {
		t.Errorf("its own worker has refused it, and a minute later it goes to %q", got)
	}
}

// Somebody has given the workers their sites, and one of them took a last job before it heard of that.
func TestIntegrationRefusedJustAfterThat(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.refused("a", "192.0.2.10")
	w.exec(`UPDATE worker_sites SET added_at = (SELECT finished_at FROM enrichment_schedule) - interval '20 seconds'`)
	w.clean()
	if got := w.goTo(); got != "a=harbor" {
		t.Errorf("it goes to %q", got)
	}
}

// The same, but the workers got their sites before they were upgraded, and went on refusing each other's devices until then.
func TestIntegrationRefusedUntilTheUpgrade(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.exec(`UPDATE worker_sites SET added_at = $1`, w.now.Add(-time.Hour))
	w.exec(`UPDATE workers SET knows_sites = false`)
	w.refused("a", "192.0.2.10")
	w.clean()
	if got := w.goTo(); got != "" {
		t.Errorf("before the upgrade, it goes to %q", got)
	}
	w.exec(`SELECT note_worker_sites(nkey, true, '') FROM worker_keys WHERE worker_id IN ('east', 'west')`)
	w.clean()
	if got := w.goTo(); got != "a=harbor" {
		t.Errorf("after it, it goes to %q", got)
	}
	// Whoever goes on saying the same isn't news.
	w.exec(`UPDATE worker_sites SET added_at = '2020-01-01'`)
	w.exec(`SELECT note_worker_sites(nkey, true, '') FROM worker_keys WHERE worker_id IN ('east', 'west')`)
	w.want("the next time", `SELECT count(*) FROM worker_sites WHERE added_at > '2020-01-01'`, "0")
}

// It was refused, and can't be scanned at all by now. Then nothing wakes it up, again and again.
func TestIntegrationRefusedAndNowExcluded(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.refused("a", "192.0.2.10")
	w.exec(`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', 'x', 'lan', '192.0.2.0/28')`)
	w.exec(`UPDATE enrichment_schedule SET due_at = 'infinity'`)
	w.exec(`UPDATE worker_sites SET added_at = $1`, w.now.Add(time.Minute))
	w.clean()
	w.want("when it's due", `SELECT due_at FROM enrichment_schedule`, "infinity")
	w.exec(`DELETE FROM exclusions`)
	w.clean()
	if got := w.goTo(); got != "a=harbor" {
		t.Errorf("once it can be, it goes to %q", got)
	}
}

// refused adds a device that a worker at the wrong site has refused seven times in a row, up to now.
func (w *world) refused(id, ip string) {
	w.t.Helper()
	w.comesTo(id, ip)
	if got := w.goTo(); !strings.HasPrefix(got, id+"=") {
		w.t.Fatal(got)
	}
	w.exec(`UPDATE enrichment_jobs SET finished_at = $1, outcome = 'refused', worker_id = 'west'`, w.now)
	w.exec(`UPDATE enrichment_schedule SET finished_at = greatest(issued_at, $1), outcome = 'refused', refused_looks = 7, refusals = '[{"ip": "192.0.2.10", "why": "guarded"}]', due_at = $1::timestamptz + interval '10 hours'`, w.now)
	w.step(time.Minute)
	w.heard("w1", "east", "west")
}

// Another site's worker never steps in, and one that has sites and doesn't know about that yet is another site's, too.
func TestIntegrationAnOldWorkerOfAnotherSite(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	w.exec(`DELETE FROM worker_address_spaces WHERE worker_id = 'w1'`)
	w.exec(`UPDATE workers SET knows_sites = false WHERE worker_id = 'west'`)
	w.comesTo("a", "192.0.2.10")
	w.step(2 * time.Hour)
	w.heard("west")
	if got := w.goTo(); got != "" {
		t.Errorf("harbor's own is away, and it goes to %q", got)
	}
	w.want("who scans there", `SELECT worker_id FROM scan_workers('acme', 'lan', 'harbor', '`+w.now.Format(time.RFC3339)+`')`, "east")
}

// Whoever only scans a few networks has everything else on the list of what's never scanned, which makes hundreds of entries. They count, and stay
// one condition: every round asks this several times.
func TestIntegrationHundredsThatAreNeverScanned(t *testing.T) {
	t.Parallel()
	w := twoSites(t)
	var never []netip.Prefix
	for i := range 199 {
		never = append(never, netip.PrefixFrom(netip.AddrFrom4([4]byte{172, 16, byte(i), 0}), 24))
	}
	never = append(never, netip.MustParsePrefix("192.0.2.0/28")) // the last one is the one that counts
	w.r.cfg.Never = never
	w.comesTo("a", "192.0.2.10")
	w.bind("a", "lan", "198.51.100.10")
	w.exec(`UPDATE devices SET site_id = 'harbor'`)
	if got := w.goTo(); got != "a=mill" {
		t.Errorf("it goes to %q", got)
	}
	one, all := atSite("$1", "d", "a", "$2", never[:1]...), atSite("$1", "d", "a", "$2", never...)
	if a, b := strings.Count(one, "<<="), strings.Count(all, "<<="); a != b {
		t.Errorf("one entry makes %d conditions, and 200 make %d", a, b)
	}
}
