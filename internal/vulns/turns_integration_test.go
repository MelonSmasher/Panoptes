//go:build integration

package vulns

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/vulns/feed"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// A device can offer old software on hundreds of ports, and change it with every scan. The others mustn't have to
// wait for it, and it doesn't get out of being compared that way either.
func TestIntegrationOneDeviceDoesNotHoldUpTheOthers(t *testing.T) {
	t.Parallel()
	const normal, ports, cves, inTurn = 100, 256, 100, 10
	w := newWorld(t)
	w.e.cfg.Turn = inTurn * cves
	var list []feed.CVE
	for i := range cves {
		list = append(list, w.record(fmt.Sprintf("CVE-2024-%04d", i), "server", "2.0", "high"))
	}
	w.load(list...)
	w.kev("CVE-2024-0007")
	rnd := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // it's to be the same each time

	devices := `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', $2 || n, 1, 'mac', 'active', $1, false, $1, $1, $1 FROM generate_series(1, $3::integer) n`
	w.exec(devices, w.now, "good", normal)
	w.exec(devices, w.now, "bad", 1)
	w.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
		SELECT 'acme', device_id, 'lan', CASE device_id WHEN 'bad1' THEN '192.0.2.1'::inet ELSE '198.51.100.0'::inet + substr(device_id, 5)::integer END, device_id, 1, $1, $1, '30 minutes' FROM devices`, w.now)
	w.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, cpes, service, worker_id, first_seen, since, last_seen)
		SELECT 'acme', 'lan', ip, 'tcp', p, 1, device_id, '{cpe:2.3:a:example:tool:1.0:*:*:*:*:*:*:*}', '', 'w1', $1, $1, $1 FROM bindings, generate_series(1, CASE device_id WHEN 'bad1' THEN $2 ELSE 3 END) p`, w.now, ports)
	// drain works until the queue is empty, and returns for how many seconds nobody could have a turn.
	drain := func() (idle int) {
		t.Helper()
		for n := 0; len(w.lines(`SELECT 1 FROM vuln_queue`)) > 0; n++ {
			if n > 500 {
				t.Fatal("it doesn't come to an end")
			}
			done, err := w.e.Step(w.ctx, 50)
			if err != nil {
				t.Fatal(err)
			}
			if done == 0 {
				idle++
				w.step(time.Second)
			}
		}
		return idle
	}
	drain()
	w.events()

	type wait struct {
		since time.Time
		turns int // that the bad one has had meanwhile
	}
	waiting := map[string]*wait{}
	var most wait
	var longest time.Duration
	change := `UPDATE active_services SET cpes = ARRAY['cpe:2.3:a:example:server:1.' || $3::integer || ':*:*:*:*:*:*:*'] WHERE device_id = $1 AND port = ANY ($2::integer[])`
	at := func() string {
		return strings.Join(w.lines(`SELECT round_at FROM vuln_queue WHERE device_id = 'bad1'`), "")
	}
	turns, told := 0, false
	w.exec(`UPDATE active_services SET cpes = '{cpe:2.3:a:example:server:1.0:*:*:*:*:*:*:*}' WHERE device_id = 'bad1'`)
	for n := 1; turns < 2*ports/inTurn; n++ {
		if n > 3000 {
			t.Fatalf("the bad one has only had %d turns", turns)
		}
		w.step(500 * time.Millisecond)
		w.exec(change, "bad1", []int{1 + rnd.IntN(ports), 1 + rnd.IntN(ports)}, n) // each time in another version
		for range rnd.IntN(4) {
			id := fmt.Sprintf("good%d", 1+rnd.IntN(normal))
			if waiting[id] == nil { // whoever changes while it waits goes to the end again
				w.exec(change, id, []int{1 + rnd.IntN(3)}, n)
				waiting[id] = &wait{since: time.Now()}
			}
		}
		for {
			before, had := at(), w.lines(`SELECT count(*) FROM vuln_matches`)[0]
			done, err := w.e.Step(w.ctx, 1)
			if err != nil {
				t.Fatal(err)
			}
			if done == 0 {
				break
			}
			if at() != before {
				turns++
				for id, x := range waiting {
					if x.turns++; x.turns > 5 {
						t.Fatalf("%s has waited for %d turns of the bad one, and still does", id, x.turns)
					}
				}
				var was, is int
				_, _ = fmt.Sscan(had+" "+w.lines(`SELECT count(*) FROM vuln_matches`)[0], &was, &is)
				if is-was > w.e.cfg.Turn {
					t.Errorf("a turn has written %d matches, want at most %d", is-was, w.e.cfg.Turn)
				}
			}
			left := w.lines(`SELECT device_id FROM vuln_queue`)
			for id, x := range waiting {
				if !strings.Contains(" "+strings.Join(left, " ")+" ", " "+id+" ") {
					most.turns, longest = max(most.turns, x.turns), max(longest, time.Since(x.since))
					delete(waiting, id)
				}
			}
			if at() != before {
				break // something changes again
			}
		}
		for _, ev := range w.events() {
			told = told || strings.HasPrefix(ev, "bad1 vuln.kev")
		}
	}
	t.Logf("the bad one had %d turns, and the others waited for up to %d of them, and up to %s", turns, most.turns, longest)
	if most.turns > 1 {
		t.Errorf("a normal device had to wait for %d turns of the bad one, want at most one", most.turns)
	}
	if longest > 30*time.Second {
		t.Errorf("a normal device had to wait for %s", longest)
	}
	if !told {
		t.Error("nobody has heard that the bad one has something that attackers use, because it changes all the time")
	}
	w.want("the services of the bad one that have been compared", w.lines(`SELECT count(DISTINCT port) FROM vuln_matches WHERE host(ip) = '192.0.2.1'`), fmt.Sprint(ports))

	// Now it stays as it is. It still pays for the work that it was.
	drain()
	w.want("everything in the end", w.lines(`SELECT count(*) FROM vuln_matches m JOIN active_services s USING (org_id, address_space_id, ip, transport, port) WHERE s.device_id = 'bad1' AND m.cpe = s.cpes[1]`), fmt.Sprint(ports*cves))
	for _, ev := range w.events() {
		if strings.HasPrefix(ev, "bad1") {
			t.Errorf("somebody hears twice of what the bad one has: %s", ev)
		}
	}

	w.exec(`UPDATE active_services SET cpes = '{cpe:2.3:a:example:server:1.5:*:*:*:*:*:*:*}' WHERE device_id = 'bad1'`)
	// 25,600 matches at 1,000 in a second, and it starts with some credit.
	if paid := drain(); paid < 15 || paid > 40 {
		t.Errorf("it had to wait for %d seconds", paid)
	}
	w.step(time.Hour)
	if _, err := w.e.Expire(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.want("what it has spent, after a while", w.lines(`SELECT device_id FROM vuln_spent`))
}

// Many ports with the same software are one comparison.
func TestIntegrationSameSoftwareIsComparedOnce(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"), w.record("CVE-2024-0002", "server", "1.5", "high"), w.record("CVE-2024-0003", "tool", "2.0", "high"))
	for port := 1; port <= 30; port++ {
		w.serve("192.0.2.1", port, w.long(), []string{"", "Debian"}[port%2], []string{"server:1.4", "server:1.6", "tool:1.0"}[port%3])
	}
	comparisons := 0
	weigh := w.e.weigh
	w.e.weigh = func(s match.Software, cve string, nvd, vendor []match.Configuration) (match.Match, bool) {
		comparisons++
		return weigh(s, cve, nvd, vendor)
	}
	w.drain()
	if want := 2 * (2 + 2 + 1); comparisons != want { // on two systems, two versions with two CVEs, and one with one
		t.Errorf("it took %d comparisons, want %d", comparisons, want)
	}
	// One that names Debian makes all of them packages.
	w.want("the matches", w.lines(`SELECT cve_id, confidence, count(*) FROM vuln_matches GROUP BY 1, 2 ORDER BY 1, 2`), "CVE-2024-0001 possible 20", "CVE-2024-0002 possible 10", "CVE-2024-0003 possible 10")
}

// Every service has its turn, wherever a round begins and ends, and whichever come and go meanwhile.
func TestIntegrationRounds(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.e.cfg.Turn = 1 // one service at a time
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"))
	compared := func() string {
		return strings.Join(w.lines(`SELECT port FROM vuln_matches ORDER BY port`), " ")
	}
	step := func(want string) {
		t.Helper()
		if n, err := w.e.Step(w.ctx, 1); err != nil || n != 1 {
			t.Fatalf("%d, %v", n, err)
		}
		if got := compared(); got != want {
			t.Errorf("after a turn, %q have been compared, want %q", got, want)
		}
	}
	for _, port := range []int{1, 2, 3, 4} {
		w.serve("192.0.2.1", port, w.long(), "", "server:1.0")
	}
	step("1")
	step("1 2")
	w.want("nobody hears of it before the round is over", w.events())
	w.exec(`DELETE FROM active_services WHERE port = 2`) // the one that it has got to
	step("1 3")                                          // a new round begins, and goes on from there
	w.want("the round was interrupted, so people hear of what's there", w.events(), "d1 vuln.new false CVE-2024-0001")
	w.serve("192.0.2.1", 5, w.long(), "", "server:1.0")
	step("1 3 4")
	step("1 3 4 5")
	w.want("the queue before the last ones", w.lines(`SELECT device_id FROM vuln_queue`), "d1")
	step("1 3 4 5") // 1 once more
	w.want("the queue still", w.lines(`SELECT device_id FROM vuln_queue`), "d1")
	step("1 3 4 5") // and 3
	w.want("the queue after the round", w.lines(`SELECT device_id FROM vuln_queue`))
	w.want("the events", w.events())
}

// An upgrade can come while a device is being compared, one service after the other, and so can news about a CVE.
// What only the older rules were sure of mustn't get out then. Everything else still does, however often something changes.
func TestIntegrationNewRulesInTheMiddleOfARound(t *testing.T) {
	t.Parallel()
	const elsewhere, here = "CVE-2024-0001", "CVE-2024-0002" // the first only matters on Windows
	w := newWorld(t)
	w.e.cfg.Turn = 1 // one service at a time
	older, newer := *w.e, w.e
	older.rules--
	older.weigh = func(s match.Software, _ string, nvd, vendor []match.Configuration) (match.Match, bool) {
		m, ok := s.Weigh(nvd, vendor)
		m.Confidence, m.Caveats = match.Likely, nil // they were sure of everything
		return m, ok
	}
	w.e = &older
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	c := w.record(elsewhere, "server", "2.0", "high")
	c.Configurations[0].Operator = "AND"
	c.Configurations[0].Nodes = append(c.Configurations[0].Nodes, match.Node{Operator: "OR", Criteria: []match.Criterion{{Criteria: "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}}})
	w.load(c, w.record(here, "server", "2.0", "high"))
	w.kev("CVE-2024-0009") // the first list is no news
	for port := 1; port <= 5; port++ {
		w.serve("192.0.2.1", port, w.long(), "", "server:1.4")
	}
	w.want("by the older rules", w.drain(), "d1 vuln.new false "+here+","+elsewhere)

	turn := func(what string, want ...string) {
		t.Helper()
		if n, err := w.e.Step(w.ctx, 1); err != nil || n != 1 {
			t.Fatalf("%s: %d, %v", what, n, err)
		}
		w.want(what, w.events(), want...)
	}
	change := func() { w.exec(`UPDATE vuln_queue SET stamp = nextval('vuln_queue_stamp')`) }
	w.exec(`INSERT INTO vuln_queue (org_id, device_id, rematch, baseline) VALUES ('acme', 'd1', true, false)`)
	turn("the older rules begin a round")
	turn("and go on")
	w.step(time.Hour)
	w.kev("CVE-2024-0009", elsewhere, here)
	w.e = newer
	if n, err := w.e.Renew(w.ctx); err != nil || n != 1 {
		t.Fatalf("%d devices are compared again: %v", n, err)
	}
	// An older process that had begun before notes how far it has got, and knows nothing of the new rules.
	w.exec(`UPDATE vuln_queue SET round_from = '', round_at = (SELECT max(vuln_place(s)) FROM active_services s WHERE s.port < 5)`)
	turn("the first by the new rules", "d1 vuln.kev false "+here)
	for n := range 3 {
		change()
		turn(fmt.Sprintf("something has changed, %d", n))
	}
	turn("nothing has changed")
	change()
	w.want("until the round is over", w.drain())
	w.want("all matches", w.lines(`SELECT cve_id, confidence, count(*) FROM vuln_matches GROUP BY 1, 2 ORDER BY 1`), elsewhere+" possible 5", here+" likely 5")

	// Then it says what it runs on, and nobody has been told of that one.
	w.serve("192.0.2.1", 3, w.long(), "Windows", "server:1.4")
	w.want("on Windows", w.drain(), "d1 vuln.kev false "+elsewhere)
	w.want("nobody hears of it twice", w.drain())
}

// Whatever changes meanwhile, a service that has been compared by the new rules is heard of before the round is over.
func TestHadItsTurn(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		service, from, at string
		want              bool
	}{
		{"b", "", "", false}, {"b", "a", "", false}, // no round
		{"a", "", "b", true}, {"b", "", "b", true}, {"c", "", "b", false},
		{"b", "b", "d", false}, {"c", "b", "d", true}, {"e", "b", "d", false},
		{"e", "d", "b", true}, {"a", "d", "b", true}, {"c", "d", "b", false}, {"d", "d", "b", false}, // past the last one
	} {
		if got := had(tt.service, tt.from, tt.at); got != tt.want {
			t.Errorf("%s, from %q to %q: %t", tt.service, tt.from, tt.at, got)
		}
	}
}
