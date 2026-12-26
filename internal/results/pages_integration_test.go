//go:build integration

package results

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
)

// site is a web page, as a worker describes it.
func site(title, rule string, login bool) *enrichv1.Service {
	s := &enrichv1.Service{Protocol: "http", Product: "nginx", Http: &enrichv1.Http{Status: 200, Title: &title}, AboutLooked: true}
	if login {
		s.Http.Html = `<form><input type="password"></form>`
	}
	if rule != "" {
		s.About = []*enrichv1.About{{Subject: enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION, Rule: rule, Revision: 1, ObservedAt: timestamppb.New(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)), Name: strings.ToUpper(rule[:1]) + rule[1:]}}
	}
	return s
}

func pageNews(list []*eventsv1.Event) string {
	var out []string
	for _, ev := range list {
		one := func(p *eventsv1.PageSummary) string {
			return strings.TrimSpace(fmt.Sprintf("%s %s", p.GetTitle(), p.GetApp())) + map[bool]string{true: " (login)"}[p.GetLogin()]
		}
		c := ev.GetServicePageChanged()
		out = append(out, one(c.GetOld())+" > "+one(c.GetNew()))
	}
	return strings.Join(out, "; ")
}

// A page is another one if two scans in a row say so, going by its title, its application and whether it wants a password.
func TestIntegrationAWebPageChanges(t *testing.T) {
	t.Parallel()
	broken := site("Bad Gateway", "", false)
	broken.Http.Status = 502
	missing := site("Not found", "", false)
	missing.Http.Status = 404
	cut := site("Half", "", false)
	cut.Unfinished = true
	for name, tt := range map[string]struct {
		looks []*enrichv1.Service
		want  string
	}{
		"counter appears":             {[]*enrichv1.Service{site("Inbox", "", false), site("(3) Inbox", "", false), site("(3) Inbox", "", false)}, ""},
		"counter goes":                {[]*enrichv1.Service{site("Inbox (3)", "", false), site("Inbox", "", false), site("Inbox", "", false)}, ""},
		"new title after counter":     {[]*enrichv1.Service{site("Router (2)", "", false), site("Login", "", false), site("Login", "", false)}, "Router (2) > Login"},
		"a clock":                     {[]*enrichv1.Service{site("Home 9:03", "", false), site("Home 10:59", "", false), site("Home 10:59", "", false)}, ""},
		"a session":                   {[]*enrichv1.Service{site("Home session 778", "", false), site("Home session 11994", "", false), site("Home session 11994", "", false)}, ""},
		"login comes and goes":        {[]*enrichv1.Service{site("Home", "", false), site("Home", "", true), site("Home", "", false), site("Home", "", true)}, ""},
		"restart":                     {[]*enrichv1.Service{site("Home", "", false), missing, missing, site("Home", "", false)}, ""},
		"nothing happens":             {[]*enrichv1.Service{site("Home", "", false), site("Home", "", false), site("Home", "", false)}, ""},
		"another title":               {[]*enrichv1.Service{site("Home", "", false), site("Hacked", "", false), site("Hacked", "", false), site("Hacked", "", false)}, "Home > Hacked"},
		"only once":                   {[]*enrichv1.Service{site("Home", "", false), site("Updating", "", false), site("Home", "", false), site("Updating", "", false), site("Home", "", false)}, ""},
		"another one each time":       {[]*enrichv1.Service{site("Monday", "", false), site("Tuesday", "", false), site("Wednesday", "", false), site("Thursday", "", false)}, ""},
		"a version":                   {[]*enrichv1.Service{site("(3) Grafana 13.4", "", false), site("(12) Grafana 13.5", "", false), site("(12) Grafana 13.5", "", false)}, ""},
		"a counter":                   {[]*enrichv1.Service{site("(3) Inbox", "", false), site("(12) inbox", "", false), site("(12) Inbox", "", false)}, ""},
		"a login that's new":          {[]*enrichv1.Service{site("Home", "", false), site("Home", "", true), site("Home", "", true)}, "Home > Home (login)"},
		"a login that's gone":         {[]*enrichv1.Service{site("Home", "", true), site("Home", "", false), site("Home", "", false)}, "Home (login) > Home"},
		"another application":         {[]*enrichv1.Service{site("Home", "gitea", false), site("Home", "forgejo", false), site("Home", "forgejo", false)}, "Home Gitea > Home Forgejo"},
		"it's recognized by now":      {[]*enrichv1.Service{site("Home", "", false), site("Home", "gitea", false), site("Home", "gitea", false)}, ""},
		"nobody can tell for a while": {[]*enrichv1.Service{site("Home", "gitea", false), site("Home", "", false), site("Home", "", false), site("Home", "forgejo", false), site("Home", "forgejo", false)}, "Home Gitea > Home Forgejo"},
		"the server has a problem":    {[]*enrichv1.Service{site("Home", "", false), broken, broken, broken, site("Home", "", false)}, ""},
		"a problem in the middle":     {[]*enrichv1.Service{site("Home", "", false), site("New", "", false), broken, site("New", "", false)}, "Home > New"},
		"no time to hear it out":      {[]*enrichv1.Service{site("Home", "", false), cut, cut}, ""},
		"something else than a page":  {[]*enrichv1.Service{site("Home", "", false), ssh("9.6"), ssh("9.6"), site("Home", "", false)}, ""},
		"back and forth, told once":   {[]*enrichv1.Service{site("A", "", false), site("B", "", false), site("B", "", false), site("A", "", false), site("A", "", false), site("B", "", false), site("B", "", false), site("A", "", false), site("A", "", false)}, "A > B; B > A"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{})
			w.device("web")
			w.bind("web", "lan", "192.0.2.10")
			for _, s := range tt.looks {
				w.apply(w.found(w.ask("web", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: s}, nil, nil))
				w.step(day)
			}
			list := w.told("web", "service.page_changed")
			if got := pageNews(list); got != tt.want {
				t.Errorf("people heard %q, want %q", got, tt.want)
			}
			for _, ev := range list {
				if ev.GetBaseline() {
					t.Errorf("it's baseline: %v", ev)
				}
			}
		})
	}
}

func TestIntegrationForwardedPageChange(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("web")
	w.bind("web", "lan", "192.0.2.10")
	for _, title := range []string{"Home", "Files", "Files"} {
		s := site(title, "", false)
		s.Data = "HTTP/1.1 200 OK\nVia: 1.1 Caddy"
		w.apply(w.found(w.ask("web", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: s}, nil, nil))
		w.step(day)
	}
	if list := w.told("web", "service.page_changed"); len(list) != 1 || !list[0].GetServicePageChanged().GetPassedOn() {
		t.Errorf("the change was %v", list)
	}
}

// Two runs of one job are one look, the same news at another address isn't any, and an address that somebody else has now
// starts anew.
func TestIntegrationWhoseWebPageChanged(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("web")
	w.bind("web", "lan", "192.0.2.10")
	w.bind("web", "lan", "192.0.2.11")
	at := func(j *enrichv1.Job, s *enrichv1.Service) {
		for i := range j.GetTargets() {
			w.apply(w.found(j, i, complete, map[uint16]*enrichv1.Service{443: s}, nil, nil))
		}
		w.step(time.Hour)
	}
	at(w.ask("web", "lan"), site("Old", "", false))
	j := w.ask("web", "lan")
	at(j, site("New", "", false))
	at(j, site("New", "", false))
	if got := pageNews(w.told("web", "service.page_changed")); got != "" {
		t.Errorf("after one job, people heard %q", got)
	}
	at(w.ask("web", "lan"), site("New", "", false))
	if got := pageNews(w.told("web", "service.page_changed")); got != "Old > New" {
		t.Errorf("a page at two addresses was told as %q", got)
	}
	w.want("what it was is kept", `SELECT host(ip), before ->> 'title', before_until IS NOT NULL FROM web_pages ORDER BY ip`, "192.0.2.10 Old true", "192.0.2.11 Old true")

	w.device("other")
	w.bind("other", "lan", "192.0.2.10")
	for range 3 {
		w.apply(w.found(w.ask("other", "lan"), 0, complete, map[uint16]*enrichv1.Service{443: site("Another's", "", false)}, nil, nil))
		w.step(time.Hour)
	}
	if got := pageNews(w.told("other", "service.page_changed")); got != "" {
		t.Errorf("somebody else has the address, and people heard %q", got)
	}
	w.want("what's known", `SELECT device_id, page ->> 'title', before IS NULL FROM web_pages WHERE ip = '192.0.2.10'`, "other Another's true")

	// What nobody has seen for months goes.
	if err := w.r.forgetPages(t.Context(), w.now.Add(pagesKept-4*time.Hour)); err != nil {
		t.Fatal(err)
	}
	w.want("before that", `SELECT count(*) FROM web_pages`, "2")
	if err := w.r.forgetPages(t.Context(), w.now.Add(pagesKept+time.Hour)); err != nil {
		t.Fatal(err)
	}
	w.want("after that", `SELECT count(*) FROM web_pages`, "0")
}

func TestIntegrationWebPageInParts(t *testing.T) {
	w := newWorld(t, Config{})
	w.device("web")
	w.bind("web", "lan", "192.0.2.10")
	for k, outcome := range []enrichv1.JobOutcome{complete, cutShort, cutShort, complete, complete} {
		title := "New"
		if k == 0 {
			title = "Old"
		}
		parts := inParts(w.found(w.ask("web", "lan"), 0, outcome, map[uint16]*enrichv1.Service{80: site(title, "", false)}, nil, nil), []uint16{80})
		w.apply(parts[0])
		if got := pageNews(w.told("web", "service.page_changed")); got != "" {
			t.Fatalf("before end of scan %d: %s", k, got)
		}
		w.apply(parts[1])
		w.step(day)
	}
	if got := pageNews(w.told("web", "service.page_changed")); got != "Old > New" {
		t.Errorf("after two complete looks: %s", got)
	}
}

func TestIntegrationWebPageMovedBeforeEnd(t *testing.T) {
	w := newWorld(t, Config{})
	w.device("web")
	w.bind("web", "lan", "192.0.2.10")
	parts := inParts(w.found(w.ask("web", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: site("Old", "", false)}, nil, nil), []uint16{80})
	w.apply(parts[0])
	w.device("new")
	w.bind("new", "lan", "192.0.2.10")
	w.apply(parts[1])
	w.want("no page for the next owner", `SELECT count(*) FROM web_pages`, "0")
	w.want("nothing left waiting", `SELECT count(*) FROM enrichment_runs WHERE pages IS NOT NULL`, "0")
}

func TestNoUnfinishedPage(t *testing.T) {
	s := site("Starting", "", false)
	s.Unfinished = true
	if pageOf(s) != nil {
		t.Fatal("an unfinished page counts")
	}
}

func TestPageTitleComparison(t *testing.T) {
	for _, pair := range [][2]string{
		{"Inbox", "[12] Inbox"}, {"Inbox (34)", "Inbox"}, {"Home 11:50 AM", "Home 1:10 PM"},
		{"Dec 24", "Jan 1"}, {"24 December", "1 January"},
		{"(9) " + strings.Repeat("x", 210), "(100) " + strings.Repeat("x", 210)},
		{"9 " + strings.Repeat("x", 198) + "Z", "100 " + strings.Repeat("x", 198) + "Z"},
	} {
		if !pageOf(site(pair[0], "", false)).is(pageOf(site(pair[1], "", false))) {
			t.Errorf("different: %q", pair)
		}
	}
	for _, pair := range [][2]string{{"May", "June"}, {"May I", "June I"}, {"Router (2)", "Login"}, {"Inbox [4] open", "Inbox open"}, {"Team AM", "Team PM"}} {
		if pageOf(site(pair[0], "", false)).is(pageOf(site(pair[1], "", false))) {
			t.Errorf("same: %q", pair)
		}
	}
}

func TestIntegrationPageConfirmationExpires(t *testing.T) {
	w := newWorld(t, Config{})
	w.device("web")
	w.bind("web", "lan", "192.0.2.10")
	read := func(title string) {
		w.apply(w.found(w.ask("web", "lan"), 0, complete, map[uint16]*enrichv1.Service{443: site(title, "", false)}, nil, nil))
	}
	read("Old")
	w.step(time.Hour)
	read("New")
	// Seen just before expiry but applied after it, when cleanup may
	// already have removed the candidate.
	w.step(30*day - time.Hour)
	late := w.found(w.ask("web", "lan"), 0, complete, map[uint16]*enrichv1.Service{443: site("New", "", false)}, nil, nil)
	w.step(time.Hour)
	w.apply(late)
	if got := pageNews(w.told("web", "service.page_changed")); got != "" {
		t.Fatalf("expired confirmation: %s", got)
	}
	w.step(time.Hour)
	read("New")
	if got := pageNews(w.told("web", "service.page_changed")); got != "Old > New" {
		t.Errorf("fresh confirmation: %s", got)
	}
}

func TestLongPageTitlesStayReadable(t *testing.T) {
	body := strings.Repeat("é", 187) + " March 2026"
	a, b := pageOf(site("9 "+body, "", false)), pageOf(site("10 "+body, "", false))
	if !a.is(b) {
		t.Error("the counter carried a title from 200 to 201 characters and made news")
	}
	long := "Building 42 Switch 9300 — Updated Dec 24 at 2:30 PM — " + body
	if got := pageOf(site(long, "", false)).summary().GetTitle(); got != string([]rune(long)[:200]) {
		t.Errorf("shown as %q", got)
	}
}
