//go:build integration

package results

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/outbox"
)

func TestIntegrationSitesAreAskedFor(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	for i, d := range []string{"proxy", "one", "plc", "new", "crowded"} {
		w.device(d)
		w.bind(d, "lan", fmt.Sprintf("192.0.2.%d", 10+i))
	}
	w.lookedUp("192.0.2.10", w.now, "A.example.com.", "b.example.com", "short", "c.example.com", "d.example.com")
	w.lookedUp("192.0.2.11", w.now, "one.example.com", "one")
	w.lookedUp("192.0.2.12", w.now, "plc.example.com", "plc2.example.com")
	w.lookedUp("192.0.2.13", w.now, "new.example.com", "new2.example.com")
	many := make([]string, 40)
	for i := range many {
		many[i] = fmt.Sprintf("n%02d.example.com", i)
	}
	w.lookedUp("192.0.2.14", w.now, many...)
	w.classified("proxy", "one", "plc", "crowded")
	w.announces("plc", "lan", "_http._tcp", "a", 502)
	usual := w.ask("one", "lan")
	for device, want := range map[string]string{
		"proxy": "a.example.com b.example.com c.example.com d.example.com", "plc": "", "new": "",
	} {
		j := w.ask(device, "lan")
		if got := strings.Join(slices.Sorted(slices.Values(j.GetTargets()[0].GetSites())), " "); got != want {
			t.Errorf("%s is asked for %q", device, got)
		}
		if more := j.GetProfile().GetTimeLimit().AsDuration() - usual.GetProfile().GetTimeLimit().AsDuration(); want != "" && more != contract.SitesTime || want == "" && more != 0 {
			t.Errorf("%s has %v more", device, more)
		}
	}
	if got := w.ask("crowded", "lan").GetTargets()[0].GetSites(); len(got) != sitesGiven {
		t.Errorf("one with %d names is asked for %d", len(many), len(got))
	}
	if got := usual.GetTargets()[0]; len(got.GetSites()) > 0 || len(got.GetNames()) != 1 {
		t.Errorf("a server with one name gets %v", got)
	}

	// What was there starts with what nobody has asked for the longest. A site is asked for when DNS has forgotten it, and a name without one isn't.
	add := func(ip, name string, days int, like bool, gone any) {
		w.exec(`INSERT INTO web_sites (org_id, address_space_id, ip, name, port, device_id, generation, secure, status, title, leads_to, cert_for_another, like_address, first_seen, last_seen, asked_at, gone_at)
			SELECT 'acme', 'lan', ip, $2, 443, device_id, generation, true, 200, '', '', false, $4, $3, $3, $3, $5 FROM bindings WHERE ip = $1::inet`, ip, name, w.now.Add(-time.Duration(days)*24*time.Hour), like, gone)
	}
	add("192.0.2.10", "d.example.com", 1, false, nil)
	add("192.0.2.10", "old.example.com", 2, false, nil)
	add("192.0.2.10", "nas.example.com", 3, true, nil)
	add("192.0.2.10", "gone.example.com", 9, false, w.now)
	add("192.0.2.11", "was.example.com", 1, false, nil)
	w.lookedUp("192.0.2.11", w.now)
	next := w.ask("proxy", "lan").GetTargets()[0].GetSites()
	known := slices.DeleteFunc(slices.Clone(next), func(name string) bool { return len(name) == len("a.example.com") && name != "d.example.com" })
	if len(next) != 5 || strings.Join(known, " ") != "old.example.com d.example.com" {
		t.Errorf("the next time, it's asked for %q", next)
	}
	if got := w.ask("one", "lan").GetTargets()[0].GetSites(); !slices.Contains(got, "was.example.com") {
		t.Errorf("a site that has no name any more isn't asked for, only %q", got)
	}
}

func TestIntegrationSitesComeAndGo(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{HistoryKept: 60 * 24 * time.Hour})
	const a, b, c = "a.example.com", "b.example.com", "c.example.com"
	w.device("proxy")
	for _, ip := range []string{"192.0.2.10", "192.0.2.11"} {
		w.bind("proxy", "lan", ip)
		w.lookedUp(ip, w.now, a, b, c)
	}
	// look has what a scan has found by each name, on the addresses in turn: nothing, what everybody gets ("="), or a title.
	look := func(found ...map[string]string) {
		t.Helper()
		w.classified("proxy")
		j := w.ask("proxy", "lan")
		r := w.found(j, 0, complete, map[uint16]*enrichv1.Service{443: siteOf("", "Everybody", 1)}, nil, nil)
		for i, on := range found {
			at := r.GetTargets()[0]
			if i > 0 {
				more := w.found(j, i, complete, map[uint16]*enrichv1.Service{443: siteOf("", "Everybody", 1)}, nil, nil).GetTargets()[0]
				at = more
				r.Targets = append(r.Targets, more)
			}
			for _, name := range j.GetTargets()[i].GetSites() {
				title, asked := on[name]
				if !asked {
					continue
				}
				s := &enrichv1.Site{Port: 443, Name: name, Secure: true, ObservedAt: at.GetServices()[0].GetObservedAt()}
				if title == "?" {
					s.Unclear = true
				} else if title != "" {
					s.Answered, s.Status, s.Title, s.LikeAddress, s.CertNotAfter = true, 200, strings.TrimPrefix(title, "="), title[0] == '=', timestamppb.New(w.now.Add(90*24*time.Hour))
				}
				at.Sites = append(at.Sites, s)
			}
		}
		w.apply(r)
		w.step(24 * time.Hour)
	}
	news := func(when string, want ...string) {
		t.Helper()
		var got []string
		for _, ev := range w.told("proxy", "service.site_changed") {
			d := ev.GetServiceSiteChanged()
			what := "+"
			if d.GetGone() {
				what = "-"
			}
			if got = append(got, what+d.GetName()+" "+d.GetTitle()); outbox.WhyQuiet(ev) != eventsv1.QuietReason_QUIET_REASON_OTHER_SITE || outbox.ForNobody(ev) || d.GetPort() != 443 {
				t.Errorf("%s, it isn't for the digest: %v", when, ev)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s, the news are %q, want %q", when, got, want)
		}
		w.exec(`DELETE FROM events`)
	}
	const sites = `SELECT name, title, CASE WHEN gone_at IS NOT NULL THEN 'gone' WHEN like_address THEN 'address' ELSE 'site' END FROM web_sites WHERE ip = '192.0.2.10' AND status > 0 ORDER BY name`
	type on = map[string]string

	w.lookedUp("192.0.2.10", w.now, a, b, c, "late.example.com", "slow.example.com", "never.example.com")
	look(on{a: "A", b: "=Everybody", c: "", "slow.example.com": "?"})
	w.want("after the first look", sites, "a.example.com A site", "b.example.com Everybody address")
	news("after the first look")
	const unsure = `SELECT name FROM web_sites WHERE ip = '192.0.2.10' AND status = 0 AND gone_at IS NOT NULL ORDER BY name`
	w.want("nobody knows", unsure, "late.example.com", "never.example.com", "slow.example.com")
	look(on{a: "A", b: "=Everybody", c: "", "late.example.com": "Late", "slow.example.com": "Slow", "never.example.com": ""})
	w.want("by now, everybody does", unsure)
	news("for sites that nobody had got to")
	look(on{a: "A", b: "=Everybody", c: "", "never.example.com": "After all"})
	news("for one that really had nothing", "+never.example.com After all")
	w.exec(`DELETE FROM web_sites WHERE name IN ('late.example.com', 'slow.example.com', 'never.example.com')`)
	look(on{a: "A2", b: "=Everybody", c: "C"})
	w.want("with one more", sites, "a.example.com A2 site", "b.example.com Everybody address", "c.example.com C site")
	news("with one more", "+c.example.com C")

	// The other address has the same, and that's no news.
	look(on{a: "A2", b: "=Everybody", c: "C"}, on{a: "A2", b: "=Everybody", c: ""})
	look(on{a: "A2", b: "=Everybody", c: "C"}, on{a: "A2", b: "=Everybody", c: "C"})
	news("at another address")

	// So is one that takes too long, and that it was asked is known all the same.
	for range 3 {
		look(on{a: "?", c: "C"}, on{a: "A2"})
	}
	w.want("of a slow one", `SELECT count(*) FROM web_sites WHERE ip = '192.0.2.10' AND name = 'a.example.com' AND asked_at > last_seen AND other IS NULL AND gone_at IS NULL`, "1")

	// One look in vain is a server that starts. Whoever wasn't asked isn't gone.
	look(on{a: "", c: "C"}, on{a: "A2"})
	look(on{a: "A2", c: "C"}, on{a: "A2"})
	look(on{a: "", c: "C"}, on{a: "A2"})
	w.want("after looks in vain", sites, "a.example.com A2 site", "b.example.com Everybody address", "c.example.com C site")
	look(on{a: "", c: "C"}, on{a: "A2"})
	w.want("at one address", sites, "a.example.com A2 gone", "b.example.com Everybody address", "c.example.com C site")
	news("while the other address still has it")
	look(on{a: "", c: "=Everybody"}, on{a: "", c: ""})
	look(on{a: "", c: "=Everybody"}, on{a: "", c: ""})
	w.want("at both", sites, "a.example.com A2 gone", "b.example.com Everybody address", "c.example.com Everybody address")
	news("at both", "-a.example.com A2", "-c.example.com C")
	look(on{a: "A3"}, on{})
	news("when it's back", "+a.example.com A3")

	// Whoever gets the address next has none of them.
	w.unbind("lan", "192.0.2.10")
	w.device("next")
	w.bind("next", "lan", "192.0.2.10")
	w.lookedUp("192.0.2.10", w.now, b, "z.example.com")
	w.classified("next")
	j := w.ask("next", "lan")
	if got := strings.Join(slices.Sorted(slices.Values(j.GetTargets()[0].GetSites())), " "); got != "b.example.com z.example.com" {
		t.Errorf("the next device is asked for %q", got)
	}
	r := w.found(j, 0, complete, map[uint16]*enrichv1.Service{443: siteOf("", "Everybody", 1)}, nil, nil)
	r.GetTargets()[0].Sites = []*enrichv1.Site{{Port: 443, Name: b, Secure: true, ObservedAt: r.GetTargets()[0].GetServices()[0].GetObservedAt(), Answered: true, Status: 200, Title: "B"}}
	w.apply(r)
	w.want("the next device's", sites, "b.example.com B site")
	if list := w.told("next", "service.site_changed"); len(list) > 0 {
		t.Errorf("its first look is news: %v", list)
	}

	if err := w.r.forgetPages(t.Context(), w.now.Add(59*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	w.want("as long as the history", `SELECT count(*) > 0 FROM web_sites`, "true")
	if err := w.r.forgetPages(t.Context(), w.now.Add(61*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	w.want("after that", `SELECT count(*) FROM web_sites`, "0")
}
