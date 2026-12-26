// Package about reads what services tell of the things behind them, such as the application that a web page belongs to
// and its version. What to look for is data, in rules.yaml: a rule is a few signs, and where the version is. The
// package asks nothing by itself. It gets what a worker has fetched already.
//
// Everything that it reads comes from the network and can be hostile. So the patterns are Go's, whose time grows only with
// the length of the text, the text has a limit, and what's taken out has to look like a version.
package about

import (
	"bytes"
	_ "embed" // the rules
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"
	"golang.org/x/net/html"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

const (
	// format is the only one that there is. A file with another one is refused. Since 2, there are questions.
	format = 2
	// maxHead is how much of a page the signs are looked for in. What says which application it is comes early. Its
	// version can come later, so that's looked for in maxHTML: only the one rule that fits does so.
	maxHead = 64 << 10
	maxHTML = 512 << 10
	// maxTitle is how much of a title anybody keeps.
	maxTitle = 1 << 10
	// maxPattern keeps a rule to what somebody can read.
	maxPattern = 200
	maxSigns   = 10
	// maxAttrs is how many scripts and style sheets of a page are looked at.
	maxAttrs = 200
)

//go:embed rules.yaml
var rules []byte

// Default returns the rules that come with Panoptes.
var Default = sync.OnceValue(func() *Set {
	s, err := Load(bytes.NewReader(rules))
	if err != nil {
		panic(err) // the tests load them too
	}
	return s
})

// Set is a set of rules, and of questions.
type Set struct {
	rules     []Rule
	questions []Question
}

// Rules returns them in their order. The first that fits a page counts.
func (s *Set) Rules() []Rule { return slices.Clone(s.rules) }

// Rule says how to recognize one thing.
type Rule struct {
	ID       string `yaml:"id"`
	Revision uint32 `yaml:"revision"`
	Name     string `yaml:"name"`
	About    string `yaml:"about"` // application, component or device
	// CPE is what the NVD calls an application, as vendor:product. Empty: it isn't compared with vulnerabilities.
	CPE string `yaml:"cpe"`
	// Server is the name of the server that it brings along, or "itself" if it doesn't say any. Empty: it needs a web server.
	Server string `yaml:"server"`
	// Signs are what gives it away. One of them is enough.
	Signs []Sign `yaml:"signs"`
	// Version are the places where its version can be, as the first group of the pattern. The first one that has any
	// counts. Nothing: a page doesn't say.
	Version []Sign `yaml:"version"`
	// Source says where the signs are from: its own page, and in which versions, the place in its source code, or its documentation.
	Source string `yaml:"source"`
	// Yes and No are examples: pages that it fits, and at least one that it could but mustn't.
	Yes []Example `yaml:"yes"`
	No  []Example `yaml:"no"`

	subject enrichv1.AboutSubject
}

// Sign fits a page if everything in it does.
type Sign struct {
	Title     *pattern            `yaml:"title"`
	HTML      *pattern            `yaml:"html"`
	Generator *pattern            `yaml:"generator"` // the page's own word for what made it
	Script    *pattern            `yaml:"script"`    // the address of a script, a style sheet or an icon
	Header    map[string]*pattern `yaml:"header"`
	// Icon are the hashes of its icon, as http.favicon.hash has them.
	Icon []int32 `yaml:"icon"`
}

// Example is a page, and what's expected of it.
type Example struct {
	Title   string            `yaml:"title"`
	HTML    string            `yaml:"html"`
	Header  map[string]string `yaml:"header"`
	Icon    int32             `yaml:"icon"`
	Version string            `yaml:"version"`
}

type pattern struct{ *regexp.Regexp }

// UnmarshalYAML refuses what's there without a value. It would count as if it weren't there, and the sign would have a
// condition less than it seems to.
func (g *Sign) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: a sign is a list of places", n.Line)
	}
	for i := 0; i < len(n.Content); i += 2 {
		key, value := n.Content[i], n.Content[i+1]
		if !slices.Contains([]string{"title", "html", "generator", "script", "header", "icon"}, key.Value) {
			return fmt.Errorf("line %d: there's no place called %q", key.Line, key.Value)
		}
		empty := func(v *yaml.Node) bool { return v.Tag == "!!null" || len(v.Content) == 0 && v.Value == "" }
		if empty(value) {
			return fmt.Errorf("line %d: %s has no value", key.Line, key.Value)
		}
		if key.Value != "header" || value.Kind != yaml.MappingNode {
			continue
		}
		for j := 0; j < len(value.Content); j += 2 {
			if name := value.Content[j]; name.Value == "" || empty(value.Content[j+1]) {
				return fmt.Errorf("line %d: the header %q has no value", name.Line, name.Value)
			}
		}
	}
	type plain Sign
	return n.Decode((*plain)(g))
}

func (p *pattern) UnmarshalYAML(n *yaml.Node) error {
	if n.Value == "" || len(n.Value) > maxPattern {
		return fmt.Errorf("line %d: a pattern has 1 to %d characters", n.Line, maxPattern)
	}
	r, err := regexp.Compile(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	if r.MatchString("") {
		return fmt.Errorf("line %d: the pattern fits everything", n.Line)
	}
	p.Regexp = r
	return nil
}

var subjects = map[string]enrichv1.AboutSubject{
	"application": enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION, "component": enrichv1.AboutSubject_ABOUT_SUBJECT_COMPONENT, "device": enrichv1.AboutSubject_ABOUT_SUBJECT_DEVICE,
}

var cpeName = regexp.MustCompile(`^[a-z0-9_.-]+:[a-z0-9_.-]+$`)

var ruleID = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`)

// Load reads rules. It refuses whatever it doesn't know, and rules that their own examples speak against.
func Load(r io.Reader) (*Set, error) {
	var file struct {
		Format    int        `yaml:"format"`
		Rules     []Rule     `yaml:"rules"`
		Questions []Question `yaml:"questions"`
	}
	d := yaml.NewDecoder(r)
	d.KnownFields(true)
	if err := d.Decode(&file); err != nil {
		return nil, fmt.Errorf("about: %w", err)
	}
	if file.Format != format {
		return nil, fmt.Errorf("about: the format is %d, and this knows %d", file.Format, format)
	}
	if len(file.Questions) > MaxQuestions {
		return nil, fmt.Errorf("about: there are %d questions, and a job has room for %d", len(file.Questions), MaxQuestions)
	}
	s := &Set{rules: file.Rules, questions: file.Questions}
	seen := map[string]bool{}
	for i := range s.rules {
		r := &s.rules[i]
		if err := r.check(); err != nil {
			return nil, fmt.Errorf("about: the rule %q: %w", r.ID, err)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("about: the rule %q is there twice", r.ID)
		}
		seen[r.ID] = true
	}
	for i := range s.rules {
		if err := s.try(&s.rules[i]); err != nil {
			return nil, fmt.Errorf("about: the rule %q: %w", s.rules[i].ID, err)
		}
	}
	for i := range s.questions {
		q := &s.questions[i]
		if seen[q.ID] {
			return nil, fmt.Errorf("about: %q is there twice", q.ID)
		}
		seen[q.ID] = true
		if err := q.check(); err != nil {
			return nil, fmt.Errorf("about: the question %q: %w", q.ID, err)
		}
	}
	return s, nil
}

// ordinary are pages that belong to nothing. A rule that fits one of them fits half of the web servers there are.
var ordinary = []Example{
	{},
	{Title: "Welcome to nginx!", HTML: "<!DOCTYPE html><html><head><title>Welcome to nginx!</title><style>html { color-scheme: light dark; }</style></head><body><h1>Welcome to nginx!</h1></body></html>", Header: map[string]string{"Server": "nginx/1.24.0"}},
	{HTML: "<html><body><h1>It works!</h1></body></html>", Header: map[string]string{"Server": "Apache/2.4.62 (Debian)"}},
	{Title: "Login", HTML: `<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta name="description" content="Login"><link rel="icon" href="/favicon.ico"><link rel="stylesheet" href="/css/style.css?v=1.2.3"></head><body><form><input name="user"><input type="password"></form></body></html>`, Header: map[string]string{"Server": "lighttpd/1.4.59", "Set-Cookie": "session=1; Path=/"}, Icon: 1},
	{Title: "Dashboard", HTML: `<!doctype html><html><head><meta name="application-name" content="Dashboard"><script type="module" src="/assets/index-BBxTfFCS.js"></script><link rel="manifest" href="/manifest.json"></head><body><noscript>You need to enable JavaScript to run this app.</noscript><div id="root"></div></body></html>`},
	{Title: "Index of /", HTML: `<html><head><title>Index of /</title></head><body><a href="../">../</a><a href="images/">images/</a></body></html>`},
	{Title: "Home", HTML: `<ul><li><a href="//192.0.2.2">Grafana</a><li><a href="//192.0.2.3">Powered by Gitea</a><li><a href="//192.0.2.4">Powered by Forgejo</a><li>Proxmox Virtual Environment<li>Nextcloud, Plex and Jellyfin</ul>`},
}

func (r *Rule) check() error {
	r.subject = subjects[r.About]
	switch {
	case !ruleID.MatchString(r.ID):
		return errors.New("an ID has small letters, digits and hyphens")
	case r.Name == "" || r.Revision == 0 || r.Source == "":
		return errors.New("it needs a name, a revision from 1 on, and a source")
	case r.subject == 0:
		return fmt.Errorf("it's about %q, which is no application, component or device", r.About)
	case len(r.Signs) == 0 || len(r.Signs) > maxSigns || len(r.Version) > maxSigns:
		return fmt.Errorf("it needs 1 to %d signs, and as many places for the version at most", maxSigns)
	case len(r.Yes) == 0 || len(r.No) == 0:
		return errors.New("it needs an example that it fits, and one that it doesn't")
	case r.CPE != "" && (!cpeName.MatchString(r.CPE) || r.subject != enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION || len(r.Version) == 0):
		return errors.New("only an application whose version is read has a CPE, as vendor:product")
	case r.Server != "" && r.CPE == "":
		return errors.New("its server only matters if it has a CPE")
	}
	for _, g := range r.Signs {
		if g.empty() {
			return errors.New("a sign that's empty fits everything")
		}
	}
	for _, g := range r.Version {
		if g.empty() {
			return errors.New("a place for the version that's empty")
		}
		if groups := g.groups(); groups != 1 {
			return fmt.Errorf("a place for the version has %d groups, and needs 1", groups)
		}
	}
	return nil
}

// try makes sure that the examples come out as they should: those under yes with all rules in place, and those under no
// with this one alone, because another one could take them first. Each sign and each place for the version needs an
// example that depends on it, or nobody would notice if it never fitted.
func (s *Set) try(r *Rule) error {
	alone := &Set{rules: []Rule{*r}}
	for i, x := range slices.Concat(r.No, ordinary) {
		if got := alone.Page(x.page()); len(got) > 0 {
			return fmt.Errorf("it fits the page %d of those that it mustn't: %q", i+1, x.Title)
		}
	}
	for i := range r.Signs {
		if !slices.ContainsFunc(r.Yes, func(x Example) bool {
			p := x.page()
			p.prepare()
			for j, g := range r.Signs {
				if _, ok := g.fits(p, false); ok != (i == j) {
					return false
				}
			}
			return true
		}) {
			return fmt.Errorf("there's no example that only has the sign %d", i+1)
		}
	}
	for i := range r.Version {
		if !slices.ContainsFunc(r.Yes, func(x Example) bool {
			p := x.page()
			p.prepare()
			_, place := r.version(p)
			return place == i
		}) {
			return fmt.Errorf("there's no example with the version in the place %d", i+1)
		}
	}
	for i, x := range r.Yes {
		got := s.Page(x.page())
		if len(got) != 1 || got[0].GetRule() != r.ID || got[0].GetVersion() != x.Version {
			return fmt.Errorf("the example %d under yes comes out as %v", i+1, got)
		}
	}
	return nil
}

func (x *Example) page() *Page {
	h := http.Header{}
	for name, value := range x.Header {
		h.Set(name, value)
	}
	p := &Page{Title: x.Title, HTML: x.HTML, Header: h}
	if x.Icon != 0 {
		p.Icon = &x.Icon
	}
	return p
}

func (g *Sign) patterns() []*pattern {
	list := []*pattern{g.Title, g.HTML, g.Generator, g.Script}
	for _, p := range g.Header {
		list = append(list, p)
	}
	return slices.DeleteFunc(list, func(p *pattern) bool { return p == nil })
}

func (g *Sign) empty() bool { return len(g.patterns()) == 0 && len(g.Icon) == 0 }

func (g *Sign) groups() int {
	n := 0
	for _, p := range g.patterns() {
		n += p.NumSubexp()
	}
	return n
}

// Page is a web page, after the redirects that lead to it.
type Page struct {
	Title  string
	HTML   string // in UTF-8
	Header http.Header
	Icon   *int32 // the hash of its icon, or nil if it has none

	head      string // the start of HTML
	generator string
	scripts   []string
	read      bool
}

// Page says what a page belongs to. It's one thing at most: the first rule that fits.
func (s *Set) Page(p *Page) []*enrichv1.About {
	p.prepare()
	for i := range s.rules {
		r := &s.rules[i]
		if !slices.ContainsFunc(r.Signs, func(g Sign) bool { _, ok := g.fits(p, false); return ok }) {
			continue
		}
		version, _ := r.version(p)
		return []*enrichv1.About{{Subject: r.subject, Rule: r.ID, Revision: r.Revision, Name: r.Name, Version: version}}
	}
	return nil
}

// version finds it on a page that the rule fits, and says in which place, or -1.
func (r *Rule) version(p *Page) (string, int) {
	for i, g := range r.Version {
		if v, ok := g.fits(p, true); ok && looksLikeOne.MatchString(v) {
			return v, i
		}
	}
	return "", -1
}

// rule returns the rule that something was recognized by, or nil if there's none any more.
func (s *Set) rule(id string) *Rule {
	if i := slices.IndexFunc(s.rules, func(r Rule) bool { return r.ID == id }); i >= 0 {
		return &s.rules[i]
	}
	return nil
}

// Names returns the CPE names of the applications that a service has told of. One that hasn't said its version has none,
// because nothing could be compared with it.
func (s *Set) Names(told []*enrichv1.About) []string {
	var names []string
	for _, a := range told {
		r := s.rule(a.GetRule())
		if r == nil || r.CPE == "" || a.GetVersion() == "" {
			continue
		}
		vendor, product, _ := strings.Cut(r.CPE, ":")
		if name := (cpe.Name{Part: "a", Vendor: vendor, Product: product, Version: strings.ToLower(a.GetVersion())}).String(); !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// PassedOn returns those of a service's CPE names that are of applications with a server of their own, if another one answers
// on the port. That one passes them on, and they can run on another machine.
func (s *Set) PassedOn(x *enrichv1.Service, names []string) []string {
	var out []string
	for _, a := range x.GetAbout() {
		r := s.rule(a.GetRule())
		if r == nil || r.CPE == "" || r.Server == "" || x.GetProduct() == "" || x.GetProduct() == r.Server {
			continue
		}
		for _, name := range names {
			if strings.HasPrefix(name, "cpe:2.3:a:"+r.CPE+":") && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	return out
}

// Check makes sure that something that a worker says is what a rule can say.
func Check(a *enrichv1.About) error {
	switch {
	case a.GetSubject() == enrichv1.AboutSubject_ABOUT_SUBJECT_UNSPECIFIED, enrichv1.AboutSubject_name[int32(a.GetSubject())] == "":
		return errors.New("it doesn't say what it's about")
	case !ruleID.MatchString(a.GetRule()) || a.GetRevision() == 0:
		return fmt.Errorf("there's no rule %q with the revision %d", a.GetRule(), a.GetRevision())
	case a.GetName() == "" || a.GetVersion() != "" && !looksLikeOne.MatchString(a.GetVersion()):
		return fmt.Errorf("it's called %q, with the version %q", a.GetName(), a.GetVersion())
	case a.GetObservedAt().CheckValid() != nil:
		return errors.New("it doesn't say when it was read")
	}
	for _, v := range []string{a.GetMaker(), a.GetModel(), a.GetSerialNumber(), a.GetFirmware()} {
		if v != "" && (a.GetSubject() != enrichv1.AboutSubject_ABOUT_SUBJECT_DEVICE || !plain.MatchString(v)) {
			return fmt.Errorf("it says %q of what's no device, or in a way that no device does", v)
		}
	}
	if len(a.GetReadings()) > 0 && a.GetSubject() != enrichv1.AboutSubject_ABOUT_SUBJECT_DEVICE {
		return errors.New("it has readings of what's no device")
	}
	return checkReadings(a.GetReadings())
}

// CheckAsked does the same for what became of a question.
func CheckAsked(a *enrichv1.Asked) error {
	if !ruleID.MatchString(a.GetRule()) || a.GetOutcome() == enrichv1.AskedOutcome_ASKED_OUTCOME_UNSPECIFIED || enrichv1.AskedOutcome_name[int32(a.GetOutcome())] == "" {
		return fmt.Errorf("the question %q has the outcome %v", a.GetRule(), a.GetOutcome())
	}
	return nil
}

// looksLikeOne is for a version. It comes from the network, and ends up in filters.
var looksLikeOne = regexp.MustCompile(`^\d[0-9A-Za-z.+~_-]{0,39}$`)

// prepare takes apart what the rules look at, once.
func (p *Page) prepare() {
	if p.read {
		return
	}
	p.read = true
	// Each has room of its own, so that many of one don't keep the other out. An address with the thing itself in it
	// isn't one.
	var scripts, links []string
	add := func(list []string, at string) []string {
		if at == "" || len(list) == maxAttrs || len(at) >= 5 && strings.EqualFold(at[:5], "data:") {
			return list
		}
		return append(list, at)
	}
	defer func() { p.scripts = append(scripts, links...) }()
	p.HTML = p.HTML[:min(len(p.HTML), maxHTML)]
	p.head = p.HTML[:min(len(p.HTML), maxHead)]
	p.Title = p.Title[:min(len(p.Title), maxTitle)]
	z := html.NewTokenizer(strings.NewReader(p.head))
	for {
		switch z.Next() {
		case html.ErrorToken:
			return
		case html.StartTagToken, html.SelfClosingTagToken:
			tag, more := z.TagName()
			name := string(tag)
			if name != "meta" && name != "script" && name != "link" {
				continue
			}
			attrs := map[string]string{}
			for n := 0; more && n < 50; n++ {
				var k, v []byte
				k, v, more = z.TagAttr()
				attrs[string(k)] = string(v)
			}
			switch name {
			case "meta":
				if p.generator == "" && strings.EqualFold(attrs["name"], "generator") {
					p.generator = attrs["content"]
				}
			case "script":
				scripts = add(scripts, attrs["src"])
			case "link":
				links = add(links, attrs["href"])
			}
		}
	}
}

// fits reports whether everything in the sign is on the page, and returns the first group of its patterns, if one has any.
// It looks at the start of the page, or at all of it.
func (g *Sign) fits(p *Page, all bool) (group string, ok bool) {
	text := p.head
	if all {
		text = p.HTML
	}
	in := func(want *pattern, texts ...string) bool {
		if want == nil {
			return true
		}
		for _, t := range texts {
			if m := want.FindStringSubmatch(t); m != nil {
				if len(m) > 1 {
					group = m[1]
				}
				return true
			}
		}
		return false
	}
	if len(g.Icon) > 0 && (p.Icon == nil || !slices.Contains(g.Icon, *p.Icon)) {
		return "", false
	}
	for name, want := range g.Header {
		if !in(want, p.Header.Values(name)...) {
			return "", false
		}
	}
	ok = in(g.Title, p.Title) && in(g.Generator, p.generator) && in(g.Script, p.scripts...) && in(g.HTML, text)
	return group, ok
}
