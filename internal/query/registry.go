// Package query is the search language: it parses what a user types into the query bar,
// works out which service, address or switch port each term is about, and reports the
// result in a form the UI can show and a compiler can turn into a search.
//
// The language follows Shodan's syntax and filter names, but a query returns devices.
// Everything the package knows about individual filters comes from the field registry,
// which also drives the index mapping, facets, autocomplete and the filter reference.
//
// The package does no I/O and never reads the clock.
package query

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// Type says how a field's values are written, compared and indexed.
type Type int

const (
	// Keyword is one whole value, matched without regard to case.
	Keyword Type = iota
	// Exact is one whole value, matched exactly: fingerprints and other digests.
	Exact
	// Words is a short string, such as a vendor or product, matched by the words in it.
	Words
	// Text is long text, matched by the words in it.
	Text
	// Name is a DNS-style name, matched by a domain suffix or by its first label.
	Name
	// Ref is a named thing that also has an ID, such as a site. Either one matches.
	Ref
	// Int is a whole number.
	Int
	// Float is a decimal number.
	Float
	// Bool is true or false.
	Bool
	// IP is a single address.
	IP
	// Net is a CIDR range that contains the address.
	Net
	// MAC is a hardware address.
	MAC
	// Time is a date, a date and time, or an age.
	Time
	// Part is text that people know a device by, found by any part of a word: see Begins and Inside. In
	// quotes, it's whole words.
	Part
	// Plain is the type of a bare word: what the device is called, or what one of its services says.
	Plain
	// Everything is the type of the all: filter, which searches every text field.
	Everything
)

var typeNames = [...]string{
	Keyword: "keyword", Exact: "exact", Words: "words", Text: "text", Name: "name", Ref: "ref",
	Int: "int", Float: "float", Bool: "bool", IP: "ip", Net: "net", MAC: "mac", Time: "time", Part: "part", Plain: "plain",
	Everything: "everything",
}

func (t Type) String() string {
	if t < 0 || int(t) >= len(typeNames) {
		return fmt.Sprintf("Type(%d)", int(t))
	}
	return typeNames[t]
}

// Comparable reports whether the type takes >, >=, < and <=.
func (t Type) Comparable() bool { return t == Int || t == Float || t == Time }

// IsString reports whether values of the type are strings the user reads as text.
func (t Type) IsString() bool {
	switch t {
	case Keyword, Exact, Words, Text, Name, Ref, MAC, Part:
		return true
	}
	return false
}

// isIn reports whether the group is g or lives somewhere inside it.
func (inner *Group) isIn(g *Group) bool {
	for ; inner != nil; inner = inner.Parent {
		if inner == g {
			return true
		}
	}
	return false
}

// A Group is a kind of object a device has many of. Terms on the same group describe one
// object, so "switch:a vlan:3" is one switch port, not two.
type Group struct {
	// Name is what messages and explanations call the object.
	Name string
	// Path is the group's nested path in the index.
	Path string
	// Parent is the group this one lives inside, or nil if it belongs to the device.
	Parent *Group
	// Phase is when the group first exists.
	Phase int
}

// The groups. A nil group means the field belongs to the device itself.
var (
	Binding       = &Group{Name: "binding", Path: "bindings", Phase: 3}
	Service       = &Group{Name: "service", Path: "services", Phase: 3}
	Location      = &Group{Name: "location", Path: "locations", Phase: 4}
	Vulnerability = &Group{Name: "vulnerability", Path: "services.vulns", Parent: Service, Phase: 6}
)

// KeyUse says which keys for scripts may use a filter.
type KeyUse int

const (
	// NoKey is what a filter has that nobody has decided about. A filter tells what's in the index by what it
	// finds, however little of that is shown.
	NoKey KeyUse = iota
	// AnyKey is for what every such key gets to see anyway.
	AnyKey
	// KeysWithVulns and KeysWithNotes are for keys that get to see these.
	KeysWithVulns
	KeysWithNotes
)

// A Field is one filter.
type Field struct {
	Name    string
	Aliases []string
	// Group is the kind of object the field describes, or nil for the device.
	Group *Group
	Type  Type
	// Phase is the first phase whose data fills the field.
	Phase int
	// Single is set when one object has at most one value for the field. Asking for two
	// values then means two objects.
	Single bool
	// Path is where the value lives in the index, below the group's path. It defaults to
	// the name. Fields may share a path when they are two ways to ask about one value.
	Path string
	// Min and Max bound an Int or a Float.
	Min, Max float64
	// Values lists every accepted value, for a field with a fixed set.
	Values []string
	// InText is set on a field with Values that bare words find too. The index keeps it like one without.
	InText bool
	// Spellings returns other words that a query takes for one of the Values. It's nil if there aren't any.
	Spellings func(value string) []string
	// Countable is set if the Values are kinds of things. Then a word for one can have an s or es at the end.
	Countable bool
	// WithTLS is the filter of the same object that says whether it uses TLS, for a field whose Values can end with classify.OverTLS.
	// One that does asks for both together: "http+ssl" is http, on a service that has_ssl. So it's one condition, also if it's excluded.
	WithTLS string
	// FreeText is set on the fields a bare word is searched for in.
	FreeText bool
	// Always is set on a field that narrows every other clause on its group instead of
	// being a term of its own, and holds the value it has when a query doesn't say.
	Always string
	// AnyAge is set on a field that says how recent a device should be. A query that uses it
	// isn't limited to recently seen devices.
	AnyAge bool
	// Ahead is set on a Time that's mostly still to come. An age is then how far ahead it is:
	// "<30d" is in less than thirty days, or already over.
	Ahead bool
	// Days is set on a Time that's asked about as a number of days since then: "<7" is less than seven days ago.
	// Dates aren't taken, because those before one have more days than those after it.
	Days bool
	// Speed is set on an Int in Mbit/s. It also takes 100M and 2.5G.
	Speed bool
	// Within is set on a Bool that's about a time: it's true for less than this long after it. The index
	// has the time, and nothing if it's never true. So what a search finds changes by itself.
	Within time.Duration
	// Pinpoints is set on a field whose value belongs to a particular device. A query for one
	// isn't limited to recently seen devices either, because a device that went away long ago
	// is still the answer. Excluding a value doesn't pick out anything, so it has no effect, and
	// neither does a part of a hardware address, which many devices can have.
	Pinpoints bool
	// Called is set on a Name that people know the device by. The index then also has its words, and what
	// they begin with and contain.
	Called bool
	// Begins is how many characters of a word a Part takes at least to find what begins with them, and
	// Inside how many to find them anywhere in it. 0 is never. Fewer only find a word that's just that.
	Begins, Inside int
	// InPlain is set on a field of the device that a bare word looks in, on top of what services say. A Part finds
	// the word there as it would by itself, and so do a Name that's Called, and a MAC. A Keyword and Words find words, and what
	// they begin with. A Part can also be of something that the device has several of, but not of a service.
	InPlain bool
	// AnyText is set on the filter that looks where a bare word does.
	AnyText bool
	// Read turns what people write for a value into what the index has, and says whether it's a value at all. Takes says for people what is.
	// What's stored has been read already.
	Read  func(string) (string, bool)
	Takes string
	// TLS is set on what has a version of TLS.
	TLS bool
	// Dotted is set on a Keyword that's a version. "1.18" also finds 1.18.0 then, but not 1.180. In quotes, it's only itself.
	Dotted bool
	// Named is set on a Keyword that's a name with a version, such as "jQuery 3.6.0". Then "jquery 3" finds it too, and "jquery" finds all of
	// them, but not "jQuery UI 1.13.2".
	Named bool
	// Versions is the Named filter that has the versions of what's in this one. A value with a version is looked for there as well.
	Versions string
	// CommasInValue is set when the value itself is a comma-separated list, so that an
	// unquoted one isn't split.
	CommasInValue bool
	// Keys says which keys for scripts may use it.
	Keys KeyUse
	// Admins is set on what only administrators get to see: who signs in to the network. all: doesn't look there either.
	Admins bool
	// Doc describes the field in the filter reference.
	Doc string
	// Example is a value for the filter reference.
	Example string
}

// IndexPath is the full path of the field's value in the index. For a Ref it is the
// object that holds the name and the ID.
func (f *Field) IndexPath() string {
	if f.Group != nil {
		return f.Group.Path + "." + f.path()
	}
	return f.path()
}

func (f *Field) path() string {
	if f.Path != "" {
		return f.Path
	}
	return f.Name
}

// sharesValue reports whether two fields are ways to ask about the same stored value.
func (f *Field) sharesValue(g *Field) bool {
	return f == g || f.Group == g.Group && f.path() == g.path() && f.Type != Part && g.Type != Part
}

// in reports whether the field's data is there in a phase.
func (f *Field) in(phase int) bool { return f.Phase <= phase }

// IsStored reports whether the field has a place of its own in the index. A Part looks at what's there for
// other fields, or for no filter.
func (f *Field) IsStored() bool {
	return f.Type != Everything && f.Type != Part && f.Type != Plain && !f.AnyText
}

// CanFacet reports whether the field's values can be listed and counted. A Net has none of
// its own, only ranges to look for an address in, and all: has everything's. Text over 256
// characters isn't listed either, but the field's other values are. What depends on the time that
// it's asked isn't in the index to be counted.
func (f *Field) CanFacet() bool {
	return !f.Reading() && f.Name != "support" && f.Type != Net && f.IsStored() && f.Within == 0 && !f.Days
}

// IsFreeText reports whether f stands for a bare word, which has no filter name.
func (f *Field) IsFreeText() bool { return f.Name == "" }

// A Dropped filter exists in Shodan but means nothing on a private network.
type Dropped struct {
	// Name is the filter, or a family of them when it ends in ".*".
	Name string
	// Hint says what to use instead.
	Hint string
}

// A Registry holds every filter. It's immutable once made.
type Registry struct {
	fields   []*Field
	byName   map[string]*Field
	dropped  []Dropped
	freeText *Field
	// called and says are the two halves of freeText, for where they have to be looked at apart.
	called, says *Field
}

// NewRegistry checks the fields and indexes them by name.
func NewRegistry(fields []*Field, dropped []Dropped) (*Registry, error) {
	r := &Registry{
		fields:  fields,
		byName:  map[string]*Field{},
		dropped: dropped,
	}
	for _, f := range fields {
		if err := checkField(f); err != nil {
			return nil, fmt.Errorf("filter %q: %w", f.Name, err)
		}
		for _, n := range append([]string{f.Name}, f.Aliases...) {
			if !validName(n) {
				return nil, fmt.Errorf("filter %q: %q isn't a valid name", f.Name, n)
			}
			if r.byName[n] != nil || r.Dropped(n) != nil {
				return nil, fmt.Errorf("filter %q: the name %q is used twice", f.Name, n)
			}
			r.byName[n] = f
		}
		if f.FreeText && r.freeText == nil {
			r.freeText = &Field{Type: Plain, Phase: f.Phase, Doc: "What the device is called, or words that a service says"}
			r.called = &Field{Type: Plain, Phase: f.Phase, Doc: "What the device is called"}
			r.says = &Field{Group: f.Group, Type: Text, Phase: f.Phase, AnyText: true, Doc: "Words that a service says"}
		}
		if f.FreeText && f.Group != r.says.Group {
			return nil, fmt.Errorf("filter %q: free text has to stay within one group", f.Name)
		}
	}
	if r.freeText == nil {
		return nil, fmt.Errorf("no field takes free text")
	}
	for _, f := range fields {
		if v := r.byName[f.Versions]; f.Versions != "" && (v == nil || !v.Named || v.Group != f.Group || v.Phase > f.Phase) {
			return nil, fmt.Errorf("filter %q: there are no versions of it in %q", f.Name, f.Versions)
		}
	}
	return r, checkPaths(fields)
}

func checkField(f *Field) error {
	switch {
	case f.Phase < 1:
		return fmt.Errorf("no phase")
	case f.Doc == "":
		return fmt.Errorf("no description")
	case f.Group != nil && f.Phase < f.Group.Phase:
		return fmt.Errorf("it comes before its group, %s", f.Group.Name)
	case (f.Type == Int || f.Type == Float) && f.Min >= f.Max:
		return fmt.Errorf("no range of values")
	case len(f.Values) > 0 && f.Type != Keyword:
		return fmt.Errorf("only a keyword can have a fixed set of values")
	case (f.Read != nil || f.Dotted) && (f.Type != Keyword && f.Type != Exact || len(f.Values) > 0):
		return fmt.Errorf("only a keyword without a fixed set of values can be read in its own way")
	case (f.Named || f.Versions != "") && (f.Type != Keyword || len(f.Values) > 0 || f.Dotted || f.Read != nil):
		return fmt.Errorf("only a plain keyword can be a name with a version, or have versions")
	case f.Spellings != nil && len(f.Values) == 0:
		return fmt.Errorf("only a fixed set of values can have other words for them")
	case f.Always != "" && (f.Type != Bool || f.Group == nil):
		return fmt.Errorf("only a yes-or-no field of a group can apply to every clause")
	case f.Within != 0 && (f.Type != Bool || f.Within < 0 || f.Always != ""):
		return fmt.Errorf("only a yes-or-no field can be true for some time")
	case f.Single && (f.Type == Text || f.Type == Name || f.Type == Everything):
		return fmt.Errorf("a %s field can't be single-valued, because one value can match several terms", f.Type)
	case f.FreeText && f.Type != Text:
		return fmt.Errorf("only a text field can take free text")
	case (f.Begins != 0 || f.Inside != 0) != (f.Type == Part) || f.Inside != 0 && f.Inside < f.Begins:
		return fmt.Errorf("only a part needs to know how long it is, and what's inside a word can't be shorter than what it begins with")
	case f.Days && f.Type != Time, f.Speed && f.Type != Int:
		return fmt.Errorf("it can't be written in days, or as a speed")
	case f.InPlain && (f.Group != nil && (f.Type != Part || f.Group.isIn(Service)) || f.Type != Part && f.Type != MAC && f.Type != Keyword && f.Type != Words):
		return fmt.Errorf("a bare word can't look in it")
	case f.AnyText && f.Type != Text:
		return fmt.Errorf("only a text field can look where bare words do")
	case f.Called && f.Type != Name:
		return fmt.Errorf("only a name can be what the device is called")
	case f.Admins && f.Group != nil: // ForAdmins only looks at the device's
		return fmt.Errorf("what only administrators get to see has to be the device's")
	case f.Type == Everything && f.Group != nil:
		return fmt.Errorf("a filter over every field belongs to the device")
	}
	return nil
}

// checkPaths rejects fields that would need one index path to be both a value and an
// object, and fields that share a path but disagree about what's stored there.
func checkPaths(fields []*Field) error {
	stored := map[string]*Field{}
	for _, f := range fields {
		if !f.IsStored() {
			continue
		}
		p := f.IndexPath()
		if o := stored[p]; o != nil && storedType(o) != storedType(f) {
			return fmt.Errorf("filters %q and %q store different things in %s", o.Name, f.Name, p)
		}
		stored[p] = f
	}
	for p, f := range stored {
		for i, c := range p {
			if c != '.' {
				continue
			}
			// A Ref's path is an object, so only its own two properties are taken.
			if o := stored[p[:i]]; o != nil && (o.Type != Ref || p == p[:i]+".id" || p == p[:i]+".name") {
				return fmt.Errorf("filter %q is stored inside the value of %q", f.Name, o.Name)
			}
		}
	}
	return nil
}

func storedType(f *Field) Type {
	switch {
	case f.Type == Net:
		return IP
	case f.Within > 0:
		return Time
	}
	return f.Type
}

// validName keeps filter names apart from addresses, which also contain colons: every name
// has a letter that isn't a hexadecimal digit before its first dot.
func validName(n string) bool {
	head, _, _ := strings.Cut(n, ".")
	if strings.Trim(head, "0123456789abcdef") == "" {
		return false
	}
	for _, c := range n {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '.' {
			return false
		}
	}
	return !strings.HasSuffix(n, ".") && !strings.Contains(n, "..")
}

// Lookup finds a filter by its name or an alias, in any case.
func (r *Registry) Lookup(name string) *Field { return r.byName[strings.ToLower(name)] }

// Dropped finds a Shodan filter that has no meaning here.
func (r *Registry) Dropped(name string) *Dropped {
	name = strings.ToLower(name)
	for i, d := range r.dropped {
		if family, ok := strings.CutSuffix(d.Name, "*"); d.Name == name || ok && strings.HasPrefix(name, family) {
			return &r.dropped[i]
		}
	}
	return nil
}

// Fields lists the filters that are available in a phase, in the registry's order.
func (r *Registry) Fields(phase int) []*Field {
	var out []*Field
	for _, f := range r.fields {
		if f.in(phase) {
			out = append(out, f)
		}
	}
	return out
}

// Groups lists the groups that have filters in a phase, parents first.
func (r *Registry) Groups(phase int) []*Group {
	var out []*Group
	var add func(*Group)
	add = func(g *Group) {
		if g == nil || slices.Contains(out, g) {
			return
		}
		add(g.Parent)
		out = append(out, g)
	}
	for _, f := range r.Fields(phase) {
		add(f.Group)
	}
	return out
}

// FreeText is the unnamed field that bare words are terms of.
func (r *Registry) FreeText() *Field { return r.freeText }

// IsCalled reports whether f is only about what a device is called: a bare word next to a filter on services.
func (r *Registry) IsCalled(f *Field) bool { return f == r.called }

// Says is the field for what services say: a bare word without its other half.
func (r *Registry) Says() *Field { return r.says }

// CalledFields lists the fields that a bare word looks in, apart from those of a service.
func (r *Registry) CalledFields(phase int) []*Field {
	return slices.DeleteFunc(r.Fields(phase), func(f *Field) bool { return !f.InPlain })
}

// FreeTextFields lists the fields of a service that a bare word looks in.
func (r *Registry) FreeTextFields(phase int) []*Field {
	return slices.DeleteFunc(r.Fields(phase), func(f *Field) bool { return !f.FreeText })
}

// AlwaysFields lists the fields that apply to every clause on their group.
func (r *Registry) AlwaysFields(phase int) []*Field {
	return slices.DeleteFunc(r.Fields(phase), func(f *Field) bool { return f.Always == "" })
}

// suggest finds the available filter whose name is closest to a mistyped one, or that somebody has written a part of: "cvss" for
// vuln.cvss, and "ssl.cert.issuer" for ssl.cert.issuer.cn.
func (r *Registry) suggest(name string, phase int) string {
	if len(name) > 2 {
		var ends, begins []string
		for _, f := range r.Fields(phase) {
			if strings.HasSuffix(f.Name, "."+name) {
				ends = append(ends, f.Name)
			}
			if strings.Contains("."+f.Name, "."+name+".") {
				begins = append(begins, f.Name)
			}
		}
		if len(ends) == 1 {
			return ends[0]
		}
		if len(ends) == 0 && len(begins) == 1 {
			return begins[0]
		}
	}
	best, bestDist := "", 3
	if len(name) < 5 {
		bestDist = 2
	}
	for _, f := range r.Fields(phase) {
		for _, n := range append([]string{f.Name}, f.Aliases...) {
			if d := editDistance(name, n, bestDist); d < bestDist {
				best, bestDist = f.Name, d
			}
		}
	}
	return best
}

// editDistance counts the letters to add, drop, change or swap with a neighbor to turn one
// name into another, up to limit. Names much longer than any filter are never compared in
// full.
func editDistance(a, b string, limit int) int {
	if len(a)-len(b) >= limit || len(b)-len(a) >= limit {
		return limit
	}
	var before []int // the row above the one above
	above := make([]int, len(b)+1)
	for j := range above {
		above[j] = j
	}
	for i := 1; i <= len(a); i++ {
		row := make([]int, len(b)+1)
		row[0] = i
		for j := 1; j <= len(b); j++ {
			change := above[j-1]
			if a[i-1] != b[j-1] {
				change++
			}
			row[j] = min(change, above[j]+1, row[j-1]+1)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				row[j] = min(row[j], before[j-2]+1)
			}
		}
		before, above = above, row
	}
	return min(above[len(b)], limit)
}

// Default is the registry of every Panoptes filter.
var Default = sync.OnceValue(func() *Registry { return registryOf(func(*Field) bool { return true }) })

func registryOf(has func(*Field) bool) *Registry {
	r, err := NewRegistry(slices.DeleteFunc(slices.Concat(
		hostFields, bindingFields, serviceFields, locationFields, readingFields,
		enrichmentFields, vulnerabilityFields, screenshotFields,
	), func(f *Field) bool { return !has(f) }), droppedFilters)
	if err != nil {
		panic("query: " + err.Error()) // a mistake in this package's own tables
	}
	return r
}

// ForUser is the registry for somebody who's signed in. What only administrators get to see isn't in there for others.
func ForUser(admin bool) *Registry {
	if admin {
		return Default()
	}
	return forOthers()
}

var forOthers = sync.OnceValue(func() *Registry { return registryOf(func(f *Field) bool { return !f.Admins }) })

// ForKey is the registry for a key for scripts. The filters that it may not use aren't in there at all. So nothing
// that goes by the registry finds anything with them: neither a bare word, nor a default.
func ForKey(vulns, notes bool) *Registry {
	return keyRegistries[[2]bool{vulns, notes}]()
}

var keyRegistries = func() map[[2]bool]func() *Registry {
	all := map[[2]bool]func() *Registry{}
	for _, vulns := range []bool{false, true} {
		for _, notes := range []bool{false, true} {
			all[[2]bool{vulns, notes}] = sync.OnceValue(func() *Registry {
				return registryOf(func(f *Field) bool {
					return f.Keys == AnyKey || f.Keys == KeysWithVulns && vulns || f.Keys == KeysWithNotes && notes
				})
			})
		}
	}
	return all
}()
