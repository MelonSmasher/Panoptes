package about

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// Loading tries every example.
func TestTheRulesThatCome(t *testing.T) {
	t.Parallel()
	s, err := Load(strings.NewReader(string(rules)))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range s.Rules() {
		if r.subject != enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION {
			t.Errorf("%s is about %s: a page alone doesn't say what a device is", r.ID, r.About)
		}
	}
	// A page that lists what somebody has at home belongs to none of it.
	links := &Page{Title: "Home", HTML: "<ul><li><a href=//192.0.2.2>Grafana</a><li><a href=//192.0.2.3>Gitea</a><li>Powered by Forgejo<li>Proxmox Virtual Environment</ul>"}
	if got := s.Page(links); got != nil {
		t.Errorf("a page with links is %v", got)
	}
	if got := s.Page(&Page{}); got != nil {
		t.Errorf("an empty page is %v", got)
	}
}

const good = `
format: 2
rules:
  - id: lab
    revision: 1
    name: Lab
    about: application
    signs: [{title: '^Lab$'}]
    version: [{html: 'version (\S+)'}]
    source: its own page, 1
    yes: [{title: Lab, html: version 1.2, version: "1.2"}]
    no: [{title: Label}]
`

func TestRulesAreRefused(t *testing.T) {
	t.Parallel()
	if _, err := Load(strings.NewReader(good)); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{
		"another format":            {"format: 2", "format: 1"},
		"a field that nobody knows": {"source: its own page, 1", "source: its own page, 1\n    script: rm"},
		"no source":                 {"source: its own page, 1", "source: ''"},
		"nothing that it's about":   {"about: application", "about: firmware"},
		"no revision":               {"revision: 1", "revision: 0"},
		"no name":                   {"name: Lab", "name: ''"},
		"an ID with a space":        {"id: lab", "id: the lab"},
		"no signs":                  {"signs: [{title: '^Lab$'}]", "signs: []"},
		"an empty sign":             {"signs: [{title: '^Lab$'}]", "signs: [{}]"},
		"a sign for everything":     {"'^Lab$'", "'.*'"},
		"a pattern that isn't one":  {"'^Lab$'", "'(Lab'"},
		"a long pattern":            {"'^Lab$'", "'" + strings.Repeat("a", maxPattern+1) + "'"},
		"a sign for every page":     {"{title: '^Lab$'}", "{html: '<'}"},
		"a place without a value":   {"{title: '^Lab$'}", "{title: '^Lab$', html: }"},
		"an empty text":             {"{title: '^Lab$'}", "{title: '^Lab$', html: ''}"},
		"a header without a value":  {"{title: '^Lab$'}", "{title: '^Lab$', header: {X-Lab: }}"},
		"a place that nobody knows": {"{title: '^Lab$'}", "{title: '^Lab$', body: x}"},
		"no icon":                   {"{title: '^Lab$'}", "{title: '^Lab$', icon: []}"},
		"a sign without an example": {"[{title: '^Lab$'}]", "[{title: '^Lab$'}, {title: '^Labs$'}]"},
		"a place for the version without an example": {`[{html: 'version (\S+)'}]`, `[{html: 'version (\S+)'}, {html: 'v(\d+)'}]`},
		"a version without a group":                  {`(\S+)`, `\S+`},
		"a version with two":                         {`(\S+)`, `(\S)(\S+)`},
		"no counterexample":                          {"no: [{title: Label}]", ""},
		"an example that's wrong":                    {`version: "1.2"`, `version: "1.3"`},
		"a counterexample that is":                   {"title: Label", "title: Lab"},
		"the same rule twice":                        {"rules:\n", "rules:\n" + good[strings.Index(good, "  - id"):]},
	} {
		text := strings.Replace(good, change[0], change[1], 1)
		if text == good {
			t.Fatalf("%s: nothing has changed", name)
		}
		if _, err := Load(strings.NewReader(text)); err == nil {
			t.Errorf("%s: it's taken", name)
		}
	}
}

// Another rule could take a counterexample first, and then nobody would notice that this one fits it too.
func TestACounterexampleIsForItsRuleAlone(t *testing.T) {
	t.Parallel()
	first := strings.ReplaceAll(good[strings.Index(good, "  - id"):], "'^Lab$'", "'^Lab'")
	first = strings.Replace(strings.Replace(first, "id: lab", "id: labs", 1), "title: Label", "title: Other", 1)
	first = strings.Replace(first, "yes: [{title: Lab,", "yes: [{title: Labs,", 1)
	second := strings.Replace(good[strings.Index(good, "  - id"):], "no: [{title: Label}]", "no: [{title: Lab}]", 1)
	if _, err := Load(strings.NewReader("format: 2\nrules:\n" + first + second)); err == nil || !strings.Contains(err.Error(), `the rule "lab": it fits the page 1`) {
		t.Errorf("got %v", err)
	}
}

// A page has more than anybody looks at, and an icon can be in its own address.
func TestWhatIsLookedAt(t *testing.T) {
	t.Parallel()
	p := &Page{Title: strings.Repeat("t", 5000), HTML: strings.Repeat(`<link href="/a.css">`, 500) + `<script src="/app.js"></script><link rel=icon href="data:image/png;base64,AAAA"><link rel=icon href="DATA:image/png;base64,BBBB">` + strings.Repeat(" ", 100_000) + "<script src=/late.js>"}
	p.prepare()
	if len(p.Title) != maxTitle || !slices.Contains(p.scripts, "/app.js") || slices.Contains(p.scripts, "/late.js") || slices.ContainsFunc(p.scripts, func(s string) bool { return strings.HasPrefix(strings.ToLower(s), "data:") }) || len(p.scripts) != maxAttrs+1 {
		t.Errorf("a title of %d, and %d addresses, the first %.60q", len(p.Title), len(p.scripts), p.scripts)
	}
	// The version can be far down.
	got := Default().Page(&Page{Title: "Code", HTML: `<script type="application/json" id="global-window-config">{"appSubUrl":""}</script>` + strings.Repeat("<p>x</p>", 30_000) + "<a>Powered by Gitea</a> <span> Version: 28.5.0 </span>"})
	if len(got) != 1 || got[0].GetVersion() != "28.5.0" {
		t.Errorf("a long page is %v", got)
	}
}

func TestWhatAWorkerMaySay(t *testing.T) {
	t.Parallel()
	fine := func() *enrichv1.About {
		return &enrichv1.About{Subject: enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION, Rule: "lab", Revision: 1, Name: "Lab", Version: "1.2", ObservedAt: timestamppb.Now()}
	}
	if err := Check(fine()); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*enrichv1.About){
		"no subject": func(a *enrichv1.About) { a.Subject = 0 }, "a subject that's none": func(a *enrichv1.About) { a.Subject = 99 },
		"no rule": func(a *enrichv1.About) { a.Rule = "" }, "a path": func(a *enrichv1.About) { a.Rule = "../a" }, "no revision": func(a *enrichv1.About) { a.Revision = 0 },
		"no name": func(a *enrichv1.About) { a.Name = "" }, "a version that's none": func(a *enrichv1.About) { a.Version = "<b>" }, "no time": func(a *enrichv1.About) { a.ObservedAt = nil },
	} {
		a := fine()
		if change(a); Check(a) == nil {
			t.Errorf("%s: it's taken", name)
		}
	}
}

// Whatever a page says goes into filters, and onto pages.
func TestOnlyVersionsAreVersions(t *testing.T) {
	t.Parallel()
	s, err := Load(strings.NewReader(good))
	if err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]string{
		"1.2": "1.2", "2026.12.3": "2026.12.3", "1.2-rc.1+x~y": "1.2-rc.1+x~y", "latest": "", "1<b>": "", "1\u202e2": "", "": "", "1" + strings.Repeat("0", 40): "",
	} {
		got := s.Page(&Page{Title: "Lab", HTML: "version " + text})
		if len(got) != 1 || got[0].GetVersion() != want {
			t.Errorf("%q: %v, want %q", text, got, want)
		}
	}
}

// A page can be made to keep a careless reader busy.
func TestHostilePages(t *testing.T) {
	t.Parallel()
	for name, page := range map[string]string{
		"nothing but tags":          strings.Repeat("<script src=a>", 100_000),
		"a tag that doesn't end":    "<script " + strings.Repeat("a=b ", 100_000),
		"almost, again and again":   strings.Repeat(`<html data-appversion="1`, 50_000),
		"almost another one":        strings.Repeat(`"buildInfo":{"version":"1`, 50_000),
		"spaces before the version": ">Powered by Gitea</a>" + strings.Repeat(" ", 500_000) + "<span>",
	} {
		start := time.Now()
		Default().Page(&Page{Title: strings.Repeat("a", 1000), HTML: page, Header: http.Header{"Set-Cookie": {strings.Repeat("x", 60_000)}}})
		// Usually it's far below a second, and 3 on a machine that's busy with other tests. A reader that goes back for each of
		// these would take minutes.
		if took := time.Since(start); took > 20*time.Second {
			t.Errorf("%s: it took %v", name, took)
		}
	}
}

func FuzzPage(f *testing.F) {
	f.Add("Grafana", `<script>grafanaBootData = {"buildInfo":{"version":"1.2.3"}}`)
	f.Fuzz(func(t *testing.T, title, page string) {
		if len(title) > 16<<10 || len(page) > 64<<10 {
			return
		}
		list1 := Default().Page(&Page{Title: title, HTML: page})
		list2 := Default().Page(&Page{Title: title, HTML: page})
		if len(list1) != len(list2) {
			t.Fatalf("nondeterministic Page: %d vs %d", len(list1), len(list2))
		}
		for i, a := range list1 {
			if a.GetName() == "" || a.GetRule() == "" || a.GetVersion() != "" && !looksLikeOne.MatchString(a.GetVersion()) {
				t.Errorf("%v", a)
			}
			if a.GetRule() != list2[i].GetRule() || a.GetVersion() != list2[i].GetVersion() {
				t.Fatalf("nondeterministic match %v vs %v", a, list2[i])
			}
			a.ObservedAt = timestamppb.New(time.Unix(1, 0))
			if err := Check(a); err != nil {
				t.Errorf("about failed Check: %v", err)
			}
		}
	})
}
