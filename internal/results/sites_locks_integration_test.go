//go:build integration

package results

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

// withSites is what a scan found at a job's first address: a page for everybody, and one for each name.
func (w *world) withSites(j *enrichv1.Job, names ...string) *contract.Result {
	w.t.Helper()
	r := w.found(j, 0, complete, map[uint16]*enrichv1.Service{443: siteOf("", "Everybody", 1)}, nil, nil)
	for _, name := range names {
		r.GetTargets()[0].Sites = append(r.GetTargets()[0].Sites, &enrichv1.Site{Port: 443, Name: name, Secure: true, ObservedAt: timestamppb.New(w.now), Answered: true, Status: 200, Title: name})
	}
	return r
}

// Whoever changes or deletes a device holds it and then wants its sites. So nobody may hold those and wait for the device.
func TestIntegrationSitesWaitForTheirDevice(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	const a, b = "a.example.com", "b.example.com"
	w.device("proxy")
	w.bind("proxy", "lan", "192.0.2.10")
	w.lookedUp("192.0.2.10", w.now, a, b)
	ask := func() *enrichv1.Job {
		w.lookedUp("192.0.2.10", w.now, a, b)
		w.classified("proxy")
		return w.ask("proxy", "lan")
	}
	w.apply(w.withSites(ask(), a, b))
	w.step(24 * time.Hour)
	for _, c := range []struct {
		what string
		do   func(ctx context.Context) error
	}{
		{"a scan", func() func(ctx context.Context) error {
			r := w.withSites(ask(), a, b)
			return func(ctx context.Context) error { return w.r.apply(ctx, r, w.now) }
		}()},
		{"another generation of its address", func(ctx context.Context) error { return w.r.clean(ctx) }},
	} {
		if c.what != "a scan" {
			w.bind("proxy", "lan", "192.0.2.10")
		}
		holds, err := w.pool.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = holds.Rollback(context.WithoutCancel(t.Context())) }()
		if _, err := holds.Exec(t.Context(), `SELECT FROM devices WHERE device_id = 'proxy' FOR NO KEY UPDATE`); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- c.do(t.Context()) }()
		for waits, until := false, time.Now().Add(30*time.Second); !waits; {
			if err := holds.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pg_backend_pid() = ANY (pg_blocking_pids(pid)))`).Scan(&waits); err != nil {
				t.Fatal(err)
			}
			if time.Now().After(until) {
				t.Fatalf("%s doesn't wait for the device", c.what)
			}
			time.Sleep(10 * time.Millisecond)
		}
		if _, err := holds.Exec(t.Context(), `SELECT FROM web_sites FOR UPDATE NOWAIT`); err != nil {
			t.Errorf("%s holds the sites while it waits for the device: %v", c.what, err)
		}
		if err := holds.Rollback(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Errorf("%s: %v", c.what, err)
		}
	}
	w.want("the sites went along", `SELECT s.name FROM web_sites s JOIN bindings b USING (org_id, address_space_id, ip, generation) WHERE b.closed_at IS NULL ORDER BY 1`, a, b)
}

func TestIntegrationSitesGoAlongWithTheirDevice(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	const a, b = "a.example.com", "b.example.com"
	w.device("proxy")
	w.bind("proxy", "lan", "192.0.2.10")
	w.lookedUp("192.0.2.10", w.now, a, b)
	w.classified("proxy")
	w.apply(w.withSites(w.ask("proxy", "lan"), a, b))
	w.exec(`DELETE FROM active_services`)
	w.bind("proxy", "lan", "192.0.2.10")
	version := func() (n int) {
		if err := w.pool.QueryRow(t.Context(), `SELECT version FROM devices`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := version()
	w.clean()
	w.want("the sites", `SELECT name, s.generation = b.generation FROM web_sites s JOIN bindings b ON b.ip = s.ip AND b.closed_at IS NULL ORDER BY 1`, a+" true", b+" true")
	if version() == before {
		t.Error("the search never hears of it")
	}
}

// Several use the other address, so nobody can say that this device has the site there.
func TestIntegrationASiteAtAContestedAddress(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	const a, b = "a.example.com", "b.example.com"
	w.device("proxy")
	for _, ip := range []string{"192.0.2.10", "192.0.2.11"} {
		w.bind("proxy", "lan", ip)
		w.lookedUp(ip, w.now, a, b)
	}
	w.classified("proxy")
	w.apply(w.withSites(w.ask("proxy", "lan"), a))
	w.exec(`INSERT INTO web_sites (org_id, address_space_id, ip, name, port, device_id, generation, secure, status, title, leads_to, cert_for_another, like_address, first_seen, last_seen, asked_at)
		SELECT org_id, address_space_id, '192.0.2.11', $1, port, device_id, 1, secure, status, $1, '', false, false, first_seen, last_seen, asked_at FROM web_sites WHERE name = $2`, b, a)
	w.exec(`DELETE FROM web_sites WHERE status = 0`)
	w.step(24 * time.Hour)
	w.classified("proxy")
	j := w.ask("proxy", "lan")
	w.exec(`UPDATE bindings SET contested = true WHERE ip = '192.0.2.11'`)
	w.apply(w.withSites(j, a, b))
	if list := w.told("proxy", "service.site_changed"); len(list) != 1 || list[0].GetServiceSiteChanged().GetName() != b {
		t.Errorf("people hear %v", list)
	}
}

// A proxy with a certificate for all names answers each of them, mostly with an error. Then nobody can tell a name without a site from one
// whose server is down, and every change between the two takes two scans.
//
// A scan has what each name got: a status with a title or a target, and a ~ if it's what a name gets that nobody has. "?" is unclear, and
// "-" nothing. It begins with "!" if there was a clear answer for a name that nobody has. What's stored has names without a site in
// parentheses.
func TestIntegrationWhatScansMakeOfAName(t *testing.T) {
	t.Parallel()
	type scan struct{ gets, stored, told string }
	w := newWorld(t, Config{})
	nr := 20
	for what, scans := range map[string][]scan{
		"it's known since an update":  {{"a=200:A b=502", "a 200, b 502", ""}, {"! a=200:A b=502~", "a 200, b 502", ""}, {"! a=200:A b=502~", "a 200, (b 502)", ""}},
		"the proxy has one bad scan":  {{"! a=200:A b=502", "a 200, b 502", ""}, {"! a=200:A b=502~", "a 200, b 502", ""}, {"! a=200:A b=502", "a 200, b 502", ""}, {"! a=200:A b=502~", "a 200, b 502", ""}},
		"an old worker in between":    {{"! a=200:A b=502~", "a 200, (b 502)", ""}, {"a=200:A b=502", "a 200, (b 502)", ""}, {"a=200:A b=502", "a 200, (b 502)", ""}, {"! a=200:A b=-", "a 200, (b 502)", ""}, {"! a=200:A b=-", "a 200", ""}},
		"an old worker sees it go":    {{"! a=502~ b=200:B", "(a 502), b 200", ""}, {"a=502 b=502", "(a 502), b 200", ""}, {"! a=502~ b=502~", "(a 502), b 200", ""}, {"! a=502~ b=502~", "(a 502), (b 502)", "-b"}},
		"an old worker sees it first": {{"! a=502~ b=-", "(a 502)", ""}, {"a=502 b=502", "(a 502)", ""}, {"! a=502~ b=502~", "(a 502), (b 502)", ""}},
		"nobody ever gets done":       {{"a=200:A b=200:B", "a 200, b 200", ""}, {"a=200:A b=-", "a 200, b 200", ""}, {"a=200:A b=-", "a 200", "-b"}},
		"it gets a site":              {{"! a=200:A b=502~", "a 200, (b 502)", ""}, {"! a=200:A b=200:B", "a 200, (b 502)", ""}, {"! a=200:A b=200:B", "a 200, b 200", "+b"}},
		"an old worker sees it":       {{"! a=200:A b=502~", "a 200, (b 502)", ""}, {"a=200:A b=200:B", "a 200, (b 502)", ""}, {"! a=200:A b=200:B", "a 200, b 200", "+b"}},
		"its site goes":               {{"! a=200:A b=200:B", "a 200, b 200", ""}, {"! a=200:A b=502~", "a 200, b 200", ""}, {"! a=200:A b=502~", "a 200, (b 502)", "-b"}},
		"with an unclear scan":        {{"! a=200:A b=200:B", "a 200, b 200", ""}, {"! a=200:A b=502~", "a 200, b 200", ""}, {"a=200:A b=?", "a 200, b 200", ""}, {"! a=200:A b=502~", "a 200, (b 502)", "-b"}},
		"it leads elsewhere":          {{"! a=200:A b=302>/b", "a 200, b 302", ""}, {"! a=200:A b=302>/~", "a 200, b 302", ""}, {"! a=200:A b=302>/~", "a 200, (b 302)", "-b"}},
		"the proxy learns the name":   {{"! a=200:A b=502~", "a 200, (b 502)", ""}, {"! a=200:A b=502", "a 200, (b 502)", ""}, {"! a=200:A b=502", "a 200, b 502", ""}},
		"nobody ever gets an answer":  {{"a=200:A b=?", "a 200", ""}, {"a=200:A b=200:B", "a 200, b 200", ""}, {"a=? b=200:B", "a 200, b 200", ""}, {"a=200:A b=?", "a 200, b 200", ""}},
	} {
		device, ip := fmt.Sprintf("proxy%d", nr), fmt.Sprintf("192.0.2.%d", nr)
		nr++
		w.device(device)
		w.bind(device, "lan", ip)
		for i, s := range scans {
			w.lookedUp(ip, w.now, "a.example.com", "b.example.com")
			w.classified(device)
			r := w.withSites(w.ask(device, "lan"), "a.example.com", "b.example.com")
			at := r.GetTargets()[0]
			gets, asked := strings.CutPrefix(s.gets, "! ")
			at.AskedNobody = asked
			for _, one := range strings.Fields(gets) {
				name, got, _ := strings.Cut(one, "=")
				to := at.GetSites()[slices.Index([]string{"a", "b"}, name)]
				got, to.LikeUnknown = strings.CutSuffix(got, "~")
				to.Title, to.Status, to.Answered = "", 0, got != "?" && got != "-"
				if to.Unclear = got == "?"; to.GetAnswered() {
					status, title, _ := strings.Cut(got, ":")
					status, to.LeadsTo, _ = strings.Cut(status, ">")
					n, _ := strconv.ParseUint(status, 10, 32)
					to.Status, to.Title = uint32(n), title
				}
			}
			w.apply(r)
			var stored []string
			rows, _ := w.pool.Query(t.Context(), `SELECT left(name, 1) || ' ' || status, like_unknown FROM web_sites WHERE ip = $1::text::inet AND gone_at IS NULL ORDER BY name`, ip)
			var text string
			var only bool
			if _, err := pgx.ForEachRow(rows, []any{&text, &only}, func() error {
				if only {
					text = "(" + text + ")"
				}
				stored = append(stored, text)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			var told []string
			for _, ev := range w.told(device, "service.site_changed") {
				what := "+"
				if ev.GetServiceSiteChanged().GetGone() {
					what = "-"
				}
				told = append(told, what+ev.GetServiceSiteChanged().GetName()[:1])
			}
			w.exec(`DELETE FROM events WHERE device_id = $1`, device)
			if got := strings.Join(stored, ", "); got != s.stored || strings.Join(told, " ") != s.told {
				t.Errorf("%s, scan %d with %q: there's %q, and people hear %q; want %q and %q", what, i+1, s.gets, got, told, s.stored, s.told)
			}
			w.step(24 * time.Hour)
		}
	}
}

// Another address of a device where the name has no site either doesn't make up for the one that's gone.
func TestIntegrationASiteAndANameElsewhere(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	const a, b = "a.example.com", "b.example.com"
	w.device("proxy")
	for _, ip := range []string{"192.0.2.10", "192.0.2.11"} {
		w.bind("proxy", "lan", ip)
	}
	for i := range 3 {
		for _, ip := range []string{"192.0.2.10", "192.0.2.11"} {
			w.lookedUp(ip, w.now, a, b)
		}
		w.classified("proxy")
		j := w.ask("proxy", "lan")
		r := w.withSites(j, a, b)
		r.GetTargets()[0].AskedNobody = true
		if i > 0 {
			s := r.GetTargets()[0].GetSites()[1]
			s.Status, s.Title, s.LikeUnknown = 502, "", true
		}
		second := w.found(j, 1, complete, map[uint16]*enrichv1.Service{443: siteOf("", "Everybody", 1)}, nil, nil).GetTargets()[0]
		second.AskedNobody = true
		second.Sites = []*enrichv1.Site{{Port: 443, Name: a, Secure: true, ObservedAt: timestamppb.New(w.now), Answered: true, Status: 200, Title: a}, {Port: 443, Name: b, Secure: true, ObservedAt: timestamppb.New(w.now), Answered: true, Status: 502, LikeUnknown: true}}
		r.Targets = append(r.Targets, second)
		w.apply(r)
		w.step(24 * time.Hour)
	}
	if list := w.told("proxy", "service.site_changed"); len(list) != 1 || list[0].GetServiceSiteChanged().GetName() != b || !list[0].GetServiceSiteChanged().GetGone() {
		t.Errorf("people hear %v", list)
	}
}

// A site is asked for as long as it's there. A name without one that nobody knows any more is of no use, and only takes a place.
func TestIntegrationForgottenNames(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	const a, b, c, d = "a.example.com", "b.example.com", "c.example.com", "d.example.com"
	w.device("proxy")
	w.bind("proxy", "lan", "192.0.2.10")
	look := func(names ...string) *enrichv1.Job {
		t.Helper()
		w.exec(`UPDATE bindings SET lookups = '[]'`)
		w.lookedUp("192.0.2.10", w.now, names...)
		w.classified("proxy")
		j := w.ask("proxy", "lan")
		r := w.withSites(j, j.GetTargets()[0].GetSites()...)
		r.GetTargets()[0].AskedNobody = true
		for _, s := range r.GetTargets()[0].GetSites() {
			if s.GetName() == a || s.GetName() == b {
				s.Status, s.Title, s.LikeUnknown = 502, "", true
			}
		}
		w.apply(r)
		w.step(24 * time.Hour)
		return j
	}
	look(a, b, c, d)
	const names = `SELECT name, like_unknown FROM web_sites ORDER BY name`
	w.want("at first", names, a+" true", b+" true", c+" false", d+" false")
	// The port goes by a site's name if it has one.
	if got := look(a, b, c).GetTargets()[0]; !slices.Equal(got.GetNames(), []string{c, a, b}) || !slices.Equal(slices.Sorted(slices.Values(got.GetSites())), []string{a, b, c, d}) {
		t.Errorf("the job has the names %q and the sites %q", got.GetNames(), got.GetSites())
	}
	if got := look(a, c).GetTargets()[0].GetSites(); !slices.Equal(slices.Sorted(slices.Values(got)), []string{a, c, d}) {
		t.Errorf("without a name in DNS, it's asked for %q", got)
	}
	w.want("then", names, a+" true", c+" false", d+" false")
	w.exec(`UPDATE bindings SET lookups = '[]'`)
	w.exec(`DELETE FROM web_sites WHERE NOT like_unknown`)
	w.lookedUp("192.0.2.10", w.now, a)
	w.classified("proxy")
	w.exec(`INSERT INTO web_sites (org_id, address_space_id, ip, name, port, device_id, generation, secure, status, title, leads_to, cert_for_another, like_address, like_unknown, first_seen, last_seen, asked_at)
		SELECT org_id, address_space_id, ip, $1, port, device_id, generation, secure, 502, '', '', false, false, true, first_seen, last_seen, asked_at FROM web_sites`, b)
	j := w.ask("proxy", "lan")
	if got := j.GetTargets()[0].GetSites(); len(got) > 0 {
		t.Errorf("a server with one name and no site is asked for %q", got)
	}
	w.apply(w.withSites(j))
	w.want("after that", names, a+" true")
	// While nobody may ask, the job has no names, and that says nothing.
	w.step(24 * time.Hour)
	w.exec(`INSERT INTO classify_queue (org_id, device_id, baseline) VALUES ('acme', 'proxy', false) ON CONFLICT DO NOTHING`)
	j = w.ask("proxy", "lan")
	if len(j.GetTargets()[0].GetNames()) > 0 {
		t.Fatalf("the job has names: %v", j.GetTargets()[0])
	}
	w.apply(w.withSites(j))
	w.want("without any names", names, a+" true")
}
