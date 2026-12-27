package technologies

import (
	"bytes"
	"net/http"
	"slices"
	"strings"
	"testing"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/about"
)

func (x *Example) page() *Page {
	h := http.Header{}
	for name, value := range x.Header {
		h.Set(name, value)
	}
	return &Page{Title: x.Title, HTML: x.HTML, Header: h}
}

// words is what a page has, as the examples write it.
func words(found []*enrichv1.HttpComponent) []string {
	var out []string
	for _, c := range found {
		out = append(out, strings.TrimSpace(c.GetName()+" "+c.GetVersion()))
	}
	slices.Sort(out)
	return out
}

// Everything in the list is tried on the pages of all others. So nothing is found that a page doesn't have, and nothing is missing.
func TestEachPageHasWhatItSays(t *testing.T) {
	t.Parallel()
	for _, one := range Default().list {
		own := false
		for i, x := range one.Pages {
			got, want := words(Default().Of(x.page())), slices.Sorted(slices.Values(x.Has))
			if !slices.Equal(got, want) {
				t.Errorf("%s, page %d: got %q, want %q", one.Name, i+1, got, want)
			}
			own = own || slices.ContainsFunc(x.Has, func(has string) bool { return has == one.Name || strings.HasPrefix(has, one.Name+" ") })
		}
		if !own && one.App == "" {
			t.Errorf("%s has no page with itself", one.Name)
		}
		// Each sign needs a page that has it, or nobody would notice if it never fitted.
		for i := range one.Signs {
			if !slices.ContainsFunc(one.Pages, func(x Example) bool {
				p := x.page()
				p.prepare()
				_, ok := one.Signs[i].on(p)
				return ok
			}) {
				t.Errorf("%s: no page has the sign %d", one.Name, i+1)
			}
		}
	}
}

// Pages that only talk about technologies, or that belong to nothing, have none.
func TestOrdinaryPages(t *testing.T) {
	t.Parallel()
	links := `<ul>`
	for _, one := range Default().list {
		links += `<li><a href="https://192.0.2.2/` + strings.ToLower(one.Name) + `/">` + one.Name + ` 1.2.3</a>, powered by ` + one.Name + `<img src="/img/` + one.Name + `.png">`
	}
	for name, p := range map[string]*Page{
		"nothing":            {},
		"nginx":              {Title: "Welcome to nginx!", HTML: "<!DOCTYPE html><html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1></body></html>", Header: http.Header{"Server": {"nginx/1.24.0"}}},
		"a login":            {Title: "Login", HTML: `<html lang="en"><head><meta charset="utf-8"><link rel="icon" href="/favicon.ico"><link rel="stylesheet" href="/css/style.css?v=1.2.3"><script src="/js/main.js"></script><script src="/js/app-1.2.3.js"></script></head><body><form><input name="user"><input type="password"></form></body></html>`, Header: http.Header{"Set-Cookie": {"session=1; Path=/", "sid=2"}}},
		"only links":         {Title: "Our applications", HTML: links},
		"links in the head":  {HTML: `<link rel="canonical" href="https://www.example.com/wp-content/jquery-3.6.0.min.js"><link rel="alternate" href="/js/jquery.min.js"><a href="/js/jquery.min.js">jquery</a>`},
		"an address in data": {HTML: `<script src="data:text/javascript,/jquery-3.6.0.min.js"></script>`},
		"names like others":  {HTML: `<script src="/js/reaction.js"></script><script src="/js/myjquery.min.js"></script><script src="/js/vuetube.js"></script><script src="/js/bootstrap.js"></script><script src="/js/triangular.js"></script>`, Header: http.Header{"X-Powered-By": {"Expresso"}}},
		"more names like others": {HTML: `<script src="/app/chart.js"></script><script src="/js/ace.min.js"></script><script src="/js/ol.js"></script><script src="/js/prototype.js"></script><script src="/js/requirements.js"></script>
			<script src="/js/momentum.js"></script><script src="/js/highlighter.js"></script><script src="/js/threejs-viewer.js"></script><script src="/js/alpines.js"></script><link rel="stylesheet" href="/css/foundation.css">`,
			Header: http.Header{"Server": {"Apache"}, "Set-Cookie": {"PHPSESSIDS=1", "csrftoken2=1", "session=1"}, "X-Powered-By": {"Our own server"}}},
	} {
		if got := words(Default().Of(p)); len(got) > 0 {
			t.Errorf("%s: %q", name, got)
		}
	}
	// These could be in anybody's wiki.
	for _, title := range []string{"Nagios: how we set it up", "Nagios Core", "Graylog Web Interface", "Login to Cacti", "Login to Webmin", "Bitwarden Web vault", "Apache Tomcat/9 on Debian", "Argo CD", "Rancher", "Alertmanager", "ownCloud", "Install | OPNsense", "Swagger UI", "Jenkins", "SonarQube"} {
		if got := words(Default().Of(&Page{Title: title, HTML: "<h1>" + title + "</h1><p>" + links})); len(got) > 0 {
			t.Errorf("a page called %s: %q", title, got)
		}
	}
	// Package about has pages of its own, with their applications. This one comes with a library.
	also := map[string]string{"phpmyadmin": "CodeMirror"}
	for _, r := range about.Default().Rules() {
		for i, x := range slices.Concat(r.Yes, r.No) {
			h := http.Header{}
			for name, value := range x.Header {
				h.Set(name, value)
			}
			told := about.Default().Page(&about.Page{Title: x.Title, HTML: x.HTML, Header: h})
			got := Default().Of(&Page{Title: x.Title, HTML: x.HTML, Header: h, About: told})
			for _, c := range got {
				if one := Default().list[Default().name[strings.ToLower(c.GetName())]]; (one.App == "" || len(told) == 0 || one.App != told[0].GetRule()) && c.GetName() != also[r.ID] {
					t.Errorf("the page %d of %s has %s", i+1, r.Name, c.GetName())
				}
			}
		}
	}
}

func TestVersionsInAddresses(t *testing.T) {
	t.Parallel()
	for address, want := range map[string]string{
		"/jquery-3.6.0.js": "jQuery 3.6.0", "/js/jquery-3.6.0.slim.min.js": "jQuery 3.6.0", "/js/jquery.3.6.0.min.js": "jQuery 3.6.0", "jquery-1.11.0-rc1.min.js": "jQuery 1.11.0-rc1", "/JS/jQuery-3.5.1.min.js?x=1#y": "jQuery 3.5.1",
		"/libs/jquery/3.6.0/jquery.min.js": "jQuery 3.6.0", "/libs/jquery/3.6.0/dist/jquery.min.js": "jQuery 3.6.0", "/jquery-3.6.0/jquery.min.js": "jQuery 3.6.0", "https://files.example.com/jquery@3.6.0/dist/jquery.js": "jQuery 3.6.0",
		// The numbers are the page's own, a wish, or a hash.
		"/js/jquery.min.js?v=3.6.0": "jQuery", "/js/jquery.min.js?20240101": "jQuery", "/v2.1.0/js/jquery.min.js": "jQuery", "https://files.example.com/jquery@3/dist/jquery.js": "jQuery", "https://files.example.com/npm/jquery@3.6/dist/jquery.js": "jQuery",
		"/assets/jquery-0123456789abcdef0123456789abcdef.js": "jQuery", "/js/jquery.min.0a1b2c3d.js": "jQuery",
		"/js/jquery-ui.min.js": "jQuery, jQuery UI", "/jquery": "", "/jquery.min.js/other": "", "/js/jquery.php": "", "/js/notjquery-3.6.0.js": "",
		"/js/jquery-3.6.0.min.js" + strings.Repeat("x", maxAddress): "", "/" + strings.Repeat("x", maxAddress) + "/jquery-3.6.0.min.js": "", // nobody has files as far down as that
	} {
		if got := strings.Join(words(Default().Of(&Page{HTML: `<script src="` + address + `"></script>`})), ", "); got != want {
			t.Errorf("%.80s: %q, want %q", address, got, want)
		}
	}
}

// Many pages have their scripts at the end. What an application says of itself counts as well.
func TestWhereItIsLookedFor(t *testing.T) {
	t.Parallel()
	late := `<p>` + strings.Repeat("x", 300_000) + `<script src="/js/jquery-3.6.0.min.js"></script>`
	if got := words(Default().Of(&Page{HTML: late})); !slices.Equal(got, []string{"jQuery 3.6.0"}) {
		t.Errorf("at the end: %q", got)
	}
	s, err := Load(strings.NewReader("format: 1\ntechnologies: [{name: Lab, kinds: [Tests], app: grafana, source: here}]"))
	if err != nil {
		t.Fatal(err)
	}
	for rule, want := range map[string]string{"grafana": "Lab 11.2.0", "other": ""} {
		if got := strings.Join(words(s.Of(&Page{About: []*enrichv1.About{{Rule: rule, Version: "11.2.0"}}})), ", "); got != want {
			t.Errorf("the application %s: %q, want %q", rule, got, want)
		}
	}
	for _, one := range Default().list {
		if one.App != "" && !slices.ContainsFunc(about.Default().Rules(), func(r about.Rule) bool { return r.ID == one.App }) {
			t.Errorf("%s: there's no rule %q", one.Name, one.App)
		}
	}
}

func TestKinds(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{"jQuery": "JavaScript libraries", "jquery": "JavaScript libraries", "WordPress": "CMS", "jQuery 3.6.0": "", "": "", "Nobody": ""} {
		if got := strings.Join(Kinds(name), ", "); got != want {
			t.Errorf("%q is %q, want %q", name, got, want)
		}
	}
}

func TestListsThatAreRefused(t *testing.T) {
	t.Parallel()
	good := `{name: Lab, kinds: [Tests], file: lab, signs: [{title: '^Lab$'}], source: here, pages: [{title: Lab, has: [Lab]}]}`
	load := func(list string) error {
		_, err := Load(strings.NewReader("format: 1\ntechnologies: [" + list + "]"))
		return err
	}
	if err := load(good); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{
		"no name": {"name: Lab, ", ""}, "no kind": {"[Tests]", "[]"}, "no source": {"source: here, ", ""}, "no page": {", pages: [{title: Lab, has: [Lab]}]", ""}, "no sign": {"file: lab, signs: [{title: '^Lab$'}], ", ""},
		"an empty value": {"file: lab", "file: "}, "an empty sign": {"{title: '^Lab$'}", "{}"}, "a pattern that fits everything": {"'^Lab$'", "'x*'"}, "a pattern that's none": {"'^Lab$'", "'('"}, "two versions": {"'^Lab$'", "'(L)(a)b'"},
		"a group in the file's name": {"file: lab", "file: (lab)"}, "a field that nobody knows": {"file: lab", "files: lab"}, "a folder without a file": {"file: lab", "folder: lab"}, "a long pattern": {"'^Lab$'", "'" + strings.Repeat("x", 201) + "'"},
		"a pattern that costs much": {"'^Lab$'", "'Lab[^>]{0,500}x'"}, "an address without letters": {"title: '^Lab$'", `script: '\d+'`}, "a page without letters": {"title: '^Lab$'", `html: '\d+|x+'`}, "a file without letters": {"file: lab", `file: '\d+'`},
	} {
		if err := load(strings.Replace(good, change[0], change[1], 1)); err == nil {
			t.Errorf("%s: it's taken", name)
		}
	}
	if load(good+", "+good) == nil {
		t.Error("the same name twice is taken")
	}
	if _, err := Load(strings.NewReader("format: 2\ntechnologies: []")); err == nil {
		t.Error("another format is taken")
	}
}

func FuzzPage(f *testing.F) {
	f.Add("Lab", `<meta name=generator content="WordPress 6.4"><script src="/jquery-3.6.0.min.js"></script>`, "PHPSESSID=1")
	f.Fuzz(func(t *testing.T, title, page, cookie string) {
		if len(title)+len(cookie) > 16<<10 || len(page) > 64<<10 {
			return
		}
		look := func() []string {
			return words(Default().Of(&Page{Title: title, HTML: page, Header: http.Header{"Set-Cookie": {cookie}}}))
		}
		if a, b := look(), look(); !slices.Equal(a, b) {
			t.Fatalf("once %q, and once %q", a, b)
		}
	})
}

func BenchmarkPage(b *testing.B) {
	page := string(bytes.Repeat([]byte(`<div class="row"><p>Some words of a page</p><script src="/assets/app.js"></script></div>`), 700))
	for b.Loop() {
		Default().Of(&Page{Title: "Lab", HTML: page})
	}
}

// A pattern only runs where one of its words is. So they have to be in everything that it fits.
func TestWordsOfPatterns(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		`^WordPress(?: (\d+))?`: "wordpress", `(?i)jquery[.-]ui`: "jquery", `/wp-(?:content|includes)/`: "content includes", `(?:abc|xyz)+\d`: "abc xyz", `(?:abc|\d)`: "", `a?\d`: "", `(?:lab)?x`: "x",
	} {
		p, err := compile(text)
		if err != nil {
			t.Errorf("%s: %v", text, err)
		} else if got := strings.Join(p.words, " "); got != want {
			t.Errorf("%s has %q, want %q", text, got, want)
		}
	}
	for _, one := range Default().list {
		for i, x := range one.Pages {
			p := x.page()
			p.prepare()
			for _, r := range one.files {
				for _, a := range p.paths {
					if r.MatchString(a.as) && !r.can(a.lower) {
						t.Errorf("%s, page %d: %s fits %s, which has none of %q", one.Name, i+1, r, a.as, r.words)
					}
				}
			}
		}
	}
}
