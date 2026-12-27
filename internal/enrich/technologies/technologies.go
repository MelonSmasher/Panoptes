// Package technologies reads which web technologies a page uses, such as jQuery or WordPress. What to look for is data, in technologies.yaml.
// The package asks nothing by itself. It gets what a worker has fetched already.
//
// Everything that it reads comes from the network and can be hostile. So the patterns are Go's, whose time grows only with the length of
// the text. Each text is cut to a fixed length, there's a fixed number of them, and a pattern only runs where a word of it is.
package technologies

import (
	"bytes"
	_ "embed" // the list
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"
	"golang.org/x/net/html"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

const (
	// format is the only one that there is. A file with another one is refused.
	format = 1
	// maxPage is how much of a page the addresses of scripts are looked for in: many are at its end. maxHead is how much of it anything
	// else is looked for in.
	maxPage = 512 << 10
	maxHead = 64 << 10
	// A page can have any number of addresses, headers and cookies, of any length. maxAddresses is how many scripts, and how many style
	// sheets, are looked at, and maxAddress how much of each. maxValues and maxValue are the same for the rest.
	maxAddresses = 100
	maxAddress   = 300
	maxValues    = 20
	maxValue     = 300
	// maxPattern keeps a rule to what somebody can read, and maxSteps to what costs little: a pattern with many steps can take all of
	// them again for each character.
	maxPattern = 200
	maxSteps   = 350
)

//go:embed technologies.yaml
var list []byte

// Default returns the technologies that Panoptes knows.
var Default = sync.OnceValue(func() *Set {
	s, err := Load(bytes.NewReader(list))
	if err != nil {
		panic(err) // the tests load them too
	}
	return s
})

// Set is a list of technologies.
type Set struct {
	list []Technology
	name map[string]int
}

// Technology says how to tell that a page uses one.
type Technology struct {
	Name string `yaml:"name"`
	// Kinds are what it is, such as "Wikis".
	Kinds []string `yaml:"kinds"`
	// App is the rule in package about that recognizes it.
	App string `yaml:"app"`
	// File is what a library's file is called, without its version and its ending. Folder is what its folder is called, if that's something else.
	File   string `yaml:"file"`
	Folder string `yaml:"folder"`
	// Versioned says that others have files with this name too, so it only counts with a version.
	Versioned bool `yaml:"versioned"`
	// Signs are what else gives it away. One of them is enough.
	Signs []Sign `yaml:"signs"`
	// Source says where all of this is from: its maker's documentation, or a place in its source code.
	Source string `yaml:"source"`
	// Pages are examples.
	Pages []Example `yaml:"pages"`

	files []*pattern
}

// Sign fits a page if everything in it does. If a pattern has a group, that's the version.
type Sign struct {
	Title     *pattern            `yaml:"title"`
	HTML      *pattern            `yaml:"html"`
	Generator *pattern            `yaml:"generator"` // the page's own word for what made it
	Script    *pattern            `yaml:"script"`    // the address of a script, a style sheet or an icon
	Cookie    *pattern            `yaml:"cookie"`    // the name of one
	Header    map[string]*pattern `yaml:"header"`
}

// Example is a page, and everything that's found on it, with the version if there's one: "jQuery 3.6.0".
type Example struct {
	Title  string            `yaml:"title"`
	HTML   string            `yaml:"html"`
	Header map[string]string `yaml:"header"`
	Has    []string          `yaml:"has"`
}

// pattern is a regular expression, and words of which one has to be in a text that it fits, in small letters. Looking for a word costs a
// hundredth of what the expression does. So the expression only runs where it can fit.
type pattern struct {
	*regexp.Regexp
	words []string
}

func compile(text string) (*pattern, error) {
	tree, err := syntax.Parse(text, syntax.Perl)
	if err != nil {
		return nil, err
	}
	tree = tree.Simplify()
	prog, err := syntax.Compile(tree)
	if err != nil {
		return nil, err
	}
	if len(prog.Inst) > maxSteps {
		return nil, fmt.Errorf("the pattern has %d steps, and may have %d", len(prog.Inst), maxSteps)
	}
	r, err := regexp.Compile(text)
	switch {
	case err != nil:
		return nil, err
	case r.MatchString(""):
		return nil, errors.New("the pattern fits everything")
	case r.NumSubexp() > 1:
		return nil, errors.New("the pattern has more than one group")
	}
	return &pattern{r, wordsIn(tree)}, nil
}

// wordsIn returns words of which one is in every text that an expression fits, or nil if there are none.
func wordsIn(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		return []string{strings.ToLower(string(re.Rune))}
	case syntax.OpCapture, syntax.OpPlus:
		return wordsIn(re.Sub[0])
	case syntax.OpConcat: // all of it is there, so the longest will do
		var best []string
		shortest := func(words []string) int {
			n := len(words[0])
			for _, w := range words {
				n = min(n, len(w))
			}
			return n
		}
		for _, sub := range re.Sub {
			if words := wordsIn(sub); words != nil && (best == nil || shortest(words) > shortest(best)) {
				best = words
			}
		}
		return best
	case syntax.OpAlternate:
		var all []string
		for _, sub := range re.Sub {
			words := wordsIn(sub)
			if words == nil {
				return nil
			}
			all = append(all, words...)
		}
		return all
	}
	return nil
}

// can reports whether the expression can fit a text, which is in small letters here.
func (p *pattern) can(lower string) bool {
	return p.words == nil || slices.ContainsFunc(p.words, func(w string) bool { return strings.Contains(lower, w) })
}

func (p *pattern) UnmarshalYAML(n *yaml.Node) error {
	if n.Value == "" || len(n.Value) > maxPattern {
		return fmt.Errorf("line %d: a pattern has 1 to %d characters", n.Line, maxPattern)
	}
	read, err := compile(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*p = *read
	return nil
}

// text is one that patterns are looked for in, and the same in small letters.
type text struct{ as, lower string }

// texts cuts what a page has, before any pattern sees it.
func texts(list []string, most, length int) []text {
	var out []text
	for _, s := range list[:min(len(list), most)] {
		out = append(out, newText(s, length))
	}
	return out
}

func newText(s string, length int) text {
	s = s[:min(len(s), length)]
	return text{s, strings.ToLower(s)}
}

const (
	// number is a version in an address. It needs a dot: other numbers there are mostly the date or the hash of a file.
	number = `(\d+(?:\.\d+)+(?:-?(?:alpha|beta|rc)[.-]?\d*)?)`
	// built are the words that say how a file was made, and maybe a hash of what's in it.
	built = `(?:[.-](?:min|slim|bundle|full|prod|production|dev|umd|global|iife|esm|module|pkgd|all|core|legacy|pack|packed|compressed|debug|nc))*(?:[.-][0-9a-f]{8}[0-9a-f]*)?\.(?:js|mjs|css)$`
)

// prepare writes the patterns for a library's file: jquery-3.6.0.min.js, jquery/3.6.0/jquery.min.js, jquery-3.6.0-dist/jquery.js, and
// jquery@3.6.0/dist/jquery.min.js. In the last one, fewer numbers are only a wish for the newest version that begins like that.
func (t *Technology) prepare() error {
	if t.File == "" {
		return nil
	}
	folder := t.Folder
	if folder == "" {
		folder = t.File
	}
	// Any address can end with ".js", so the words are those of the name.
	add := func(name, before, after string) error {
		own, err := compile(`(?i)` + name)
		if err != nil {
			return fmt.Errorf("the name of its file or folder: %w", err)
		}
		if own.words == nil || own.NumSubexp() > 0 {
			return errors.New("the name of its file or folder needs letters that are always there, and has no group")
		}
		p, err := compile(`(?i)` + before + `(?:` + name + `)` + after)
		if err != nil {
			return fmt.Errorf("the name of its file or folder: %w", err)
		}
		p.words = own.words
		t.files = append(t.files, p)
		return nil
	}
	const start = `(?:^|/)`
	err := errors.Join(
		add(t.File, start, `[.-]v?`+number+built),
		add(folder, start, `@v?(\d+\.\d+\.\d+[0-9a-z.-]*)(?:/|$)`),
		add(folder, start, `[/-]v?`+number+`(?:-dist)?/(?:[^/]+/)*(?:`+t.File+`)`+built),
		add(folder, start, `@[\w.^~-]+(?:/|$)`), // a wish, such as jquery@3
	)
	if !t.Versioned {
		err = errors.Join(err, add(t.File, start, built))
	}
	return err
}

func (g *Sign) empty() bool {
	return g.Title == nil && g.HTML == nil && g.Generator == nil && g.Script == nil && g.Cookie == nil && len(g.Header) == 0
}

// Load reads a list. It refuses whatever it doesn't know.
func Load(r io.Reader) (*Set, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("technologies: %w", err)
	}
	var tree yaml.Node
	if err := yaml.Unmarshal(raw, &tree); err != nil {
		return nil, fmt.Errorf("technologies: %w", err)
	}
	if n := hollow(&tree); n != nil {
		return nil, fmt.Errorf("technologies: line %d: there's nothing in it", n.Line) // a sign would have a condition less than it seems to
	}
	var file struct {
		Format       int          `yaml:"format"`
		Technologies []Technology `yaml:"technologies"`
	}
	d := yaml.NewDecoder(bytes.NewReader(raw))
	d.KnownFields(true)
	if err := d.Decode(&file); err != nil {
		return nil, fmt.Errorf("technologies: %w", err)
	}
	if file.Format != format {
		return nil, fmt.Errorf("technologies: the format is %d, and this knows %d", file.Format, format)
	}
	s := &Set{list: file.Technologies, name: map[string]int{}}
	for i := range s.list {
		t := &s.list[i]
		if err := t.check(); err != nil {
			return nil, fmt.Errorf("technologies: %q: %w", t.Name, err)
		}
		if _, ok := s.name[strings.ToLower(t.Name)]; ok {
			return nil, fmt.Errorf("technologies: %q is there twice", t.Name)
		}
		s.name[strings.ToLower(t.Name)] = i
	}
	return s, nil
}

// hollow returns the first value that's empty, or nil.
func hollow(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.ScalarNode && n.Value == "" {
		return n
	}
	for _, c := range n.Content {
		if found := hollow(c); found != nil {
			return found
		}
	}
	return nil
}

func (t *Technology) check() error {
	switch {
	case t.Name == "" || len(t.Kinds) == 0 || slices.Contains(t.Kinds, "") || t.Source == "":
		return errors.New("it needs a name, a kind and a source")
	case t.App == "" && t.File == "" && len(t.Signs) == 0:
		return errors.New("it has no sign")
	case t.App == "" && len(t.Pages) == 0:
		return errors.New("it needs a page that has it")
	case t.File == "" && (t.Folder != "" || t.Versioned):
		return errors.New("it has a folder, and no file")
	}
	for i := range t.Signs {
		g := &t.Signs[i]
		if g.empty() {
			return errors.New("a sign that's empty fits everything")
		}
		if g.HTML != nil && g.HTML.words == nil || g.Script != nil && g.Script.words == nil {
			return errors.New("what's looked for in a page or an address needs letters that are always there")
		}
	}
	return t.prepare()
}

// Kinds returns what a technology is, by its name, in any case. It's nil if the name isn't known.
func Kinds(name string) []string {
	s := Default()
	i, ok := s.name[strings.ToLower(name)]
	if !ok {
		return nil
	}
	return slices.Clone(s.list[i].Kinds)
}

// Page is a web page, after the redirects that lead to it.
type Page struct {
	Title  string
	HTML   string // in UTF-8
	Header http.Header
	// About is which application it belongs to, by package about.
	About []*enrichv1.About

	title, head, generators, addresses, cookies []text
	paths                                       []text // the addresses without what's after a question mark
	headers                                     map[string][]text
}

// loads are what a page takes from the address of a link. Others only lead somewhere, such as to the same page in another language.
var loads = []string{"stylesheet", "preload", "modulepreload", "icon", "apple-touch-icon", "manifest"}

func (p *Page) prepare() {
	p.title = []text{newText(p.Title, maxValue)}
	p.head = []text{newText(p.HTML, maxHead)}
	p.headers = map[string][]text{}
	var cookies []string
	for _, c := range p.Header.Values("Set-Cookie") {
		if name, _, ok := strings.Cut(c, "="); ok {
			cookies = append(cookies, strings.TrimSpace(name))
		}
	}
	p.cookies = texts(cookies, maxValues, maxValue)
	// Each has room of its own, so that many of one don't keep the other out. What's there twice says nothing new.
	var scripts, links, generators []string
	seen := map[string]bool{}
	add := func(to *[]string, at string) {
		at = strings.TrimSpace(at)
		if len(*to) == maxAddresses || at == "" || len(at) >= 5 && strings.EqualFold(at[:5], "data:") {
			return
		}
		if at = at[:min(len(at), maxAddress)]; !seen[at] {
			seen[at] = true
			*to = append(*to, at)
		}
	}
	z := html.NewTokenizer(strings.NewReader(p.HTML[:min(len(p.HTML), maxPage)]))
	for more := true; more; {
		switch z.Next() {
		case html.ErrorToken:
			more = false
		case html.StartTagToken, html.SelfClosingTagToken:
			tag, has := z.TagName()
			name := string(tag)
			if name != "meta" && name != "script" && name != "link" {
				continue
			}
			attrs := map[string]string{}
			for n := 0; has && n < 50; n++ {
				var k, v []byte
				k, v, has = z.TagAttr()
				attrs[string(k)] = string(v)
			}
			switch {
			case name == "script":
				add(&scripts, attrs["src"])
			case name == "link" && slices.ContainsFunc(strings.Fields(strings.ToLower(attrs["rel"])), func(r string) bool { return slices.Contains(loads, r) }):
				add(&links, attrs["href"])
			case name == "meta" && strings.EqualFold(attrs["name"], "generator") && len(generators) < maxValues:
				generators = append(generators, attrs["content"])
			}
		}
	}
	p.generators = texts(generators, maxValues, maxValue)
	p.addresses = texts(append(scripts, links...), 2*maxAddresses, maxAddress)
	for _, a := range p.addresses {
		if i := strings.IndexAny(a.as, "?#"); i >= 0 {
			a = newText(a.as, i)
		}
		p.paths = append(p.paths, a)
	}
}

// under returns the values of a header.
func (p *Page) under(name string) []text {
	list, ok := p.headers[name]
	if !ok {
		list = texts(p.Header.Values(name), maxValues, maxValue)
		p.headers[name] = list
	}
	return list
}

// Of returns what a page uses, in the order of the list.
func (s *Set) Of(p *Page) []*enrichv1.HttpComponent {
	p.prepare()
	var out []*enrichv1.HttpComponent
	for i := range s.list {
		t := &s.list[i]
		if version, ok := t.on(p); ok {
			out = append(out, &enrichv1.HttpComponent{Name: t.Name, Categories: slices.Clone(t.Kinds), Version: version})
		}
	}
	return out
}

// on reports whether a page has the technology, and in which version, if anything on it says so.
func (t *Technology) on(p *Page) (version string, ok bool) {
	for _, a := range p.About {
		if t.App != "" && a.GetRule() == t.App {
			version, ok = a.GetVersion(), true
		}
	}
	for _, r := range t.files {
		if version != "" {
			break
		}
		v, found := first(r, p.paths)
		version, ok = v, ok || found
	}
	for i := range t.Signs {
		if version != "" {
			break
		}
		v, found := t.Signs[i].on(p)
		version, ok = v, ok || found
	}
	return version, ok
}

// looksLikeOne is for a version. It comes from the network, and ends up in filters.
var looksLikeOne = regexp.MustCompile(`^\d[0-9A-Za-z.+~_-]{0,39}$`)

// first returns the first version that a pattern finds in one of the texts. ok says that it's in any of them at all.
func first(r *pattern, in []text) (version string, ok bool) {
	for _, t := range in {
		if !r.can(t.lower) {
			continue
		}
		m := r.FindStringSubmatch(t.as)
		if m == nil {
			continue
		}
		ok = true
		if len(m) < 2 {
			return "", true
		}
		if v := strings.TrimRight(m[1], ".-"); looksLikeOne.MatchString(v) {
			return v, true
		}
	}
	return "", ok
}

func (g *Sign) on(p *Page) (version string, ok bool) {
	in := func(want *pattern, where []text) bool {
		if want == nil {
			return true
		}
		v, found := first(want, where)
		if version == "" {
			version = v
		}
		return found
	}
	for name, want := range g.Header {
		if !in(want, p.under(name)) {
			return "", false
		}
	}
	if !in(g.Title, p.title) || !in(g.Generator, p.generators) || !in(g.Cookie, p.cookies) || !in(g.Script, p.addresses) || !in(g.HTML, p.head) {
		return "", false
	}
	return version, true
}
